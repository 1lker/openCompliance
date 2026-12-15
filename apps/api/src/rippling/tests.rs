//! The Rippling routes against a scratch database and a synthetic Rippling company, called as the
//! route guard admits each role. No test calls Rippling.

use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    body::{Body, to_bytes},
    extract::{Query, State},
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, claim_due, claim_now,
    routes::{configure_schedule, joiners_and_leavers, read, run_now},
    rules::{MAX_DAYS_SINCE_MDM_SYNC, PLATFORMS_IN_SCOPE, Parameters, Platform, RULE, Receipt},
    test_support::{ANA, CLEO, FakeRippling, Page, TOKEN, device, listing, parameters, token_file},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::Preset,
    connector_contract::Provider,
    route_guard_app::serving,
    test_catalog::tests::{app, get, post, select_for_reviewer, sign_in},
};
use open_compliance_connectors::{
    hr_roster::{self, Recorded, Status},
    test_settings::{self, Change as SettingChange, Value as SettingValue},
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
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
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
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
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
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn scheduled(
    state: &AppState,
    rippling: &Rippling,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
    enabled: bool,
) -> Answer {
    scheduled_every(state, rippling, headers, workspace, member, 24, enabled).await
}

async fn scheduled_every(
    state: &AppState,
    rippling: &Rippling,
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
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn count(pool: &PgPool, sql: &str, workspace: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap()
}

/// The people roster the people tests of other connectors read for the workspace.
async fn common_roster(pool: &PgPool, workspace: &str) -> Recorded {
    let mut connection = pool.acquire().await.unwrap();
    let recorded = hr_roster::latest(&mut connection, workspace)
        .await
        .unwrap()
        .single()
        .cloned()
        .expect("the run recorded no roster");
    assert_eq!(recorded.provider, Provider::Rippling);
    recorded
}

/// The outcome of each end date check recorded for the workspace, oldest first, as its exported
/// record replays offline; the replay must agree with the recorded outcome.
async fn end_date_checks(state: &AppState, operator: &HeaderMap, workspace: &str) -> Vec<String> {
    let recorded: Vec<(String, String)> = sqlx::query_as(
        "SELECT record.check_id, checks.status::text FROM connector_check_records record
         JOIN checks ON checks.workspace_id = record.workspace_id AND checks.id = record.check_id
         WHERE record.workspace_id = $1 AND record.rule_id = $2
         ORDER BY checks.checked_at, record.check_id",
    )
    .bind(workspace)
    .bind(crate::rippling::leavers::END_DATE_RULE.id)
    .fetch_all(&state.pool)
    .await
    .unwrap();
    let mut outcomes = Vec::new();
    for (check_id, outcome) in recorded {
        let payload: crate::checks::export::ExportRequest =
            serde_json::from_value(json!({ "workspaceId": workspace })).unwrap();
        let exported = serving(
            &state.access,
            Method::POST,
            "/checks/{id}/connector-record",
            crate::connector_record::export(
                State(state.clone()),
                axum::extract::Path(check_id),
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
        let bytes = axum::body::to_bytes(exported.into_body(), usize::MAX)
            .await
            .unwrap();
        let replayed = crate::connector_contract::portable::verify(
            &bytes[..],
            &digest,
            crate::test_catalog::replayable_rules(),
        )
        .unwrap();
        assert_eq!(replayed.outcome.as_str(), outcome);
        outcomes.push(outcome);
    }
    outcomes
}

/// Waits, a bounded number of times, for the run Run now started to record.
async fn recorded_run(pool: &PgPool, workspace: &str, runs: i64) {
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
    panic!("the run did not record");
}

/// Applies `parameters` to the workspace's Rippling test settings directly in PostgreSQL, for
/// tests that drive route handlers without the full test-catalog router.
async fn seed_settings(pool: &PgPool, workspace: &str, member: &str, parameters: &Parameters) {
    let mut tx = pool.begin().await.unwrap();
    let platforms = match &parameters.platforms {
        Some(platforms) if platforms.is_empty() => SettingChange::None,
        Some(platforms) => SettingChange::Operator {
            value: SettingValue::Names {
                names: platforms
                    .iter()
                    .map(|platform| platform.as_str().to_owned())
                    .collect(),
            },
        },
        None => SettingChange::Cleared,
    };
    test_settings::change(
        &mut tx,
        workspace,
        RULE.id,
        &PLATFORMS_IN_SCOPE,
        platforms,
        member,
    )
    .await
    .unwrap()
    .unwrap();
    let days = match parameters.max_days_since_mdm_sync {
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
        RULE.id,
        &MAX_DAYS_SINCE_MDM_SYNC,
        days,
        member,
    )
    .await
    .unwrap()
    .unwrap();
    tx.commit().await.unwrap();
}

async fn put(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    let response = app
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
    seed_settings(&pool, &workspace, "priya", &parameters()).await;
    let rippling = Some(Config::fixture(&workspace, fake.origin.clone(), file));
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
    // The run also recorded its roster where the people tests of other connectors read it.
    let common = common_roster(&pool, &workspace).await;
    assert!(common.roster.complete);
    assert_eq!(common.roster.people.len(), 4);
    assert!(
        common
            .roster
            .people
            .iter()
            .any(|person| person.id == CLEO && person.status == Status::Leaver)
    );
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
    // The same run records the end date check of its workers: the one who left has an end date.
    assert_eq!(
        end_date_checks(&state, &operator, &workspace).await,
        ["passed".to_owned()]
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

/// A complete run records the whole roster; a later run whose roster listing stopped part-way
/// records insufficient evidence, lists no joiners or leavers and replaces that roster with one
/// that lists nobody. After another complete run, a revoked token replaces the roster the same
/// way and shows no scope as granted.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_roster_not_read_in_full_lists_nobody_and_a_revoked_token_grants_no_scope() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let (_directory, file) = token_file();
    let fake = FakeRippling::start().await;
    fake.only_encrypted();
    seed_settings(&pool, &workspace, "priya", &parameters()).await;
    let rippling = Some(Config::fixture(
        &workspace,
        fake.origin.clone(),
        file.clone(),
    ));
    // The same company, whose second page of workers fails.
    let broken = FakeRippling::start().await;
    broken.only_encrypted();
    broken.set(
        "/workers/?limit=100&cursor=page-2",
        vec![Page::status(StatusCode::BAD_GATEWAY)],
    );
    let stopping = Some(Config::fixture(&workspace, broken.origin.clone(), file));

    started(&state, &rippling, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 1).await;
    let complete = common_roster(&pool, &workspace).await;
    assert!(complete.roster.complete);
    assert!(!complete.roster.people.is_empty());

    started(&state, &stopping, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 2).await;
    let (_, connection) = shown(&state, &stopping, &operator).await.unwrap();
    assert_eq!(connection["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(connection["roster"]["complete"], false);
    let common = common_roster(&pool, &workspace).await;
    assert!(!common.roster.complete);
    assert!(common.roster.people.is_empty());
    assert!(common.roster.as_of > complete.roster.as_of);
    assert_eq!(
        end_date_checks(&state, &operator, &workspace).await,
        ["passed".to_owned(), "insufficient_evidence".to_owned()]
    );
    assert_eq!(connection["health"], "degraded");
    let (status, error) = listed(&state, &stopping, &operator, "2026-01-01", "2026-12-31")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "roster_incomplete");

    started(&state, &rippling, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 3).await;
    let complete = common_roster(&pool, &workspace).await;
    assert!(complete.roster.complete);
    assert!(!complete.roster.people.is_empty());

    fake.revoke();
    started(&state, &rippling, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 4).await;
    let (_, connection) = shown(&state, &rippling, &operator).await.unwrap();
    assert_eq!(connection["latestRun"]["failure"], "token_refused");
    assert_eq!(connection["health"], "revoked");
    assert_eq!(connection["roster"], Value::Null);
    // A refused token read no roster: the people tests can no longer use the older one.
    let revoked = common_roster(&pool, &workspace).await;
    assert!(!revoked.roster.complete);
    assert!(revoked.roster.people.is_empty());
    assert!(revoked.roster.as_of > complete.roster.as_of);
    assert!(
        connection["scopes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|scope| scope["granted"].is_null())
    );
}

/// A roster read earlier never replaces one read later, in whatever order they are recorded: a
/// newer roster replaces an older one, and an older one recorded late leaves the newer in place.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_older_roster_never_replaces_a_newer_one() {
    use open_compliance_connectors::hr_roster::{Person, Roster};
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    session(&pool, &workspace, "priya", Role::Operator).await;
    let now = chrono::Utc::now();
    let roster = |as_of, complete: bool| Roster {
        as_of,
        complete,
        people: if complete {
            vec![Person {
                id: CLEO.to_owned(),
                status: Status::Leaver,
                source_status: "TERMINATED".to_owned(),
                start_date: None,
                end_date: None,
                work_email: Some("cleo@northwind.example".to_owned()),
                manager_id: None,
                department: None,
                title: None,
                sources: Vec::new(),
                country: None,
                candidate_id: None,
                screening: None,
            }]
        } else {
            Vec::new()
        },
        sources: Vec::new(),
        conflicts: Vec::new(),
    };
    let mut connection = pool.acquire().await.unwrap();
    for (as_of, complete, latest_complete) in [
        (now - chrono::Duration::hours(3), true, true),
        // A newer roster read in part replaces the older complete one.
        (now - chrono::Duration::hours(2), false, false),
        // An older complete roster recorded late does not replace it.
        (now - chrono::Duration::hours(3), true, false),
        // A newer complete roster does.
        (now, true, true),
        // Nor does a roster read in part before it.
        (now - chrono::Duration::hours(1), false, true),
    ] {
        hr_roster::record(
            &mut connection,
            &workspace,
            Provider::Rippling,
            &roster(as_of, complete),
        )
        .await
        .unwrap();
        let latest = hr_roster::latest(&mut connection, &workspace)
            .await
            .unwrap()
            .single()
            .cloned()
            .unwrap();
        assert_eq!(latest.roster.complete, latest_complete, "{as_of}");
        assert_eq!(latest.roster.people.len(), usize::from(latest_complete));
    }
}

/// The end date check fails when a worker who left has no end date and is not applicable when
/// nobody has left; each record replays offline to the outcome it recorded.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_end_date_check_fails_or_is_not_applicable_and_each_record_replays() {
    use super::test_support::{DEV, worker};
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let (_directory, file) = token_file();
    let fake = FakeRippling::start().await;
    fake.only_encrypted();
    seed_settings(&pool, &workspace, "priya", &parameters()).await;
    let rippling = Some(Config::fixture(&workspace, fake.origin.clone(), file));
    let last_page = |workers| vec![Page::ok(listing(workers, None))];
    // Cleo left with no end date recorded.
    fake.set(
        "/workers/?limit=100&cursor=page-2",
        last_page(vec![worker(
            CLEO,
            "TERMINATED",
            "2024-06-01",
            None,
            "cleo@northwind.example",
        )]),
    );
    started(&state, &rippling, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 1).await;
    // Nobody has left.
    fake.set(
        "/workers/?limit=100&cursor=page-2",
        last_page(vec![worker(
            DEV,
            "HIRED",
            "2027-01-04",
            None,
            "dev@northwind.example",
        )]),
    );
    started(&state, &rippling, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 2).await;
    assert_eq!(
        end_date_checks(&state, &operator, &workspace).await,
        ["failed".to_owned(), "not_applicable".to_owned()]
    );
}

/// A company with no worker and no department, whose token Rippling then refuses on the devices
/// listing, has read two listings in full: the run is recorded as it read, not as a refused token,
/// which the database holds to a run that read nothing.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_empty_company_whose_token_is_refused_on_one_listing_records_its_run() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeRippling::start().await;
    for path in ["/workers/?limit=100", "/departments/?limit=100"] {
        fake.set(path, vec![Page::ok(listing(Vec::new(), None))]);
    }
    fake.set(
        "/devices/?limit=100",
        vec![Page::status(StatusCode::UNAUTHORIZED)],
    );
    let (_directory, file) = token_file();
    seed_settings(&pool, &workspace, "priya", &parameters()).await;
    let rippling = Some(Config::fixture(&workspace, fake.origin.clone(), file));
    started(&state, &rippling, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 1).await;
    let (_, connection) = shown(&state, &rippling, &operator).await.unwrap();
    assert_eq!(connection["latestRun"]["failure"], Value::Null);
    assert_eq!(connection["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(connection["roster"]["complete"], true);
    assert_eq!(connection["health"], "degraded");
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
    let rippling = Some(Config::fixture(&workspace, fake.origin.clone(), file));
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
    let rippling = Some(Config::fixture(&owner, fake.origin.clone(), file));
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

/// A company with more devices than one exported record can list still records a check whose
/// export the operator can download and verify offline.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_company_with_many_devices_records_a_check_that_exports() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeRippling::start().await;
    let mut devices: Vec<Value> = (0..400)
        .map(|n| device(&format!("dev-{n:04}"), "MACOS", Some(true), Some(1), ANA))
        .collect();
    devices[399] = device("dev-0399", "WINDOWS", Some(false), Some(1), ANA);
    fake.set(
        "/devices/?limit=100",
        vec![Page::ok(listing(devices, None))],
    );
    let (_directory, file) = token_file();
    seed_settings(&pool, &workspace, "priya", &parameters()).await;
    let rippling = Some(Config::fixture(&workspace, fake.origin.clone(), file));
    started(&state, &rippling, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 1).await;
    let check_id: String =
        sqlx::query_scalar("SELECT check_id FROM rippling_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let payload: crate::checks::export::ExportRequest =
        serde_json::from_value(json!({ "workspaceId": workspace })).unwrap();
    let exported = serving(
        &state.access,
        Method::POST,
        "/checks/{id}/connector-record",
        crate::connector_record::export(
            State(state.clone()),
            axum::extract::Path(check_id),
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
    let bytes = axum::body::to_bytes(exported.into_body(), usize::MAX)
        .await
        .unwrap();
    let record = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(record.contains("device-dev-0399"));
    assert!(record.contains("devices-not-listed"));
    assert!(!record.contains(TOKEN));
    let verified = crate::connector_contract::portable::verify_judged(
        &bytes[..],
        &digest,
        crate::test_catalog::replayable_rules(),
        &crate::test_catalog::replay_judges(),
    )
    .unwrap();
    assert_eq!(verified.outcome.as_str(), "failed");
    assert_eq!(verified.settings.len(), 2);
}

/// The Connectors screen lists Rippling with its token file, and disconnecting it there stops
/// Run now and the schedule until it is reconnected. A deployment without Rippling has no such
/// connector.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn rippling_disconnects_and_reconnects_on_the_connectors_screen() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeRippling::start().await;
    let (_directory, file) = token_file();
    let config = Config::fixture(&workspace, fake.origin.clone(), file.clone());
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let member = |workspace: &str| json!({ "workspaceId": workspace, "memberId": "priya" });

    let (status, inventory) = get(&deployment, "/api/connectors/inventory", &operator).await;
    assert_eq!(status, StatusCode::OK, "{inventory}");
    let listed = inventory["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|connector| connector["provider"] == "rippling")
        .cloned()
        .unwrap();
    assert_eq!(listed["collection"], "connected");
    assert_eq!(listed["secretReference"]["source"], "file");
    assert_eq!(
        listed["secretReference"]["reference"],
        file.display().to_string()
    );
    assert!(!inventory.to_string().contains(TOKEN));

    let (status, changed) = post(
        &deployment,
        "/api/connectors/inventory/rippling/disconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["connector"]["collection"], "disconnected");
    let (_, connection) = get(&deployment, "/api/connectors/rippling", &operator).await;
    assert_eq!(connection["disconnected"], true);
    let (status, error) = post(
        &deployment,
        "/api/connectors/rippling/runs",
        &operator,
        member(&workspace),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "connector_disconnected");
    assert_eq!(fake.hits("/workers/?limit=100"), 0);

    let (status, changed) = post(
        &deployment,
        "/api/connectors/inventory/rippling/reconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    assert_eq!(changed["connector"]["collection"], "connected");
    let (status, _) = post(
        &deployment,
        "/api/connectors/rippling/runs",
        &operator,
        member(&workspace),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 1).await;

    // Without Rippling configured on the server, an active roster row can still be disconnected
    // (returning `not_configured` and clearing the ghost row) so operators can resolve an HR
    // source conflict after removing env vars; reconnect while unconfigured and any subsequent
    // disconnect after the ghost row is cleared return 404.
    let elsewhere = app(&pool, None);
    let (status, _) = post(
        &elsewhere,
        "/api/connectors/inventory/rippling/reconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, cleared) = post(
        &elsewhere,
        "/api/connectors/inventory/rippling/disconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cleared}");
    assert_eq!(cleared["connector"]["collection"], "not_configured");
    let (status, _) = post(
        &elsewhere,
        "/api/connectors/inventory/rippling/disconnect",
        &operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let other_workspace = access::random_token().unwrap();
    let other_operator = sign_in(&pool, &elsewhere, &other_workspace, "alex", Role::Operator).await;
    let (status, _) = post(
        &elsewhere,
        "/api/connectors/inventory/rippling/disconnect",
        &other_operator,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

/// The router refuses a period that is missing or not a day; a write naming another member, or
/// sent from another origin, is refused; and Run now while another run holds the company says so.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_routes_refuse_a_bad_period_another_member_another_origin_and_a_second_run() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let fake = FakeRippling::start().await;
    let (_directory, file) = token_file();
    let config = Config::fixture(&workspace, fake.origin.clone(), file);
    let deployment = app(&pool, None).layer(Extension(config.clone()));
    let cookie = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    for query in [
        "",
        "?from=2026-01-01",
        "?to=2026-03-31",
        "?from=2026-02-30&to=2026-03-31",
    ] {
        let (status, error) = get(
            &deployment,
            &format!("/api/connectors/rippling/joiners-and-leavers{query}"),
            &cookie,
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{query}");
        assert_eq!(error["error"], "invalid_request", "{query}");
    }

    let rippling = Some(config);
    let operator = session(&pool, &workspace, "omar", Role::Operator).await;
    let (status, error) = started(&state, &rippling, &operator, &workspace, "priya")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(error["error"], "permission_denied");
    let mut elsewhere = operator.clone();
    elsewhere.insert(header::ORIGIN, "https://elsewhere.example".parse().unwrap());
    let (status, _) = started(&state, &rippling, &elsewhere, &workspace, "omar")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = scheduled(&state, &rippling, &elsewhere, &workspace, "omar", true)
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::FORBIDDEN);

    let mut tx = pool.begin().await.unwrap();
    assert!(claim_now(&mut tx, &workspace).await.unwrap().is_some());
    tx.commit().await.unwrap();
    let (status, error) = started(&state, &rippling, &operator, &workspace, "omar")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "rippling_run_in_progress");
    assert_eq!(fake.hits("/workers/?limit=100"), 0);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events WHERE workspace_id = $1
               AND kind IN ('rippling_collected', 'rippling_schedule_configured')",
            &workspace
        )
        .await,
        0
    );
}

/// No scheduled run starts until an operator enables the schedule. Enabled, it is due at once
/// and one claim holds it; disabled, nothing is due. An interval outside 1 to 168 hours is
/// refused, and a disconnected connector cannot be turned on.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_schedule_is_off_until_an_operator_enables_it() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeRippling::start().await;
    let (_directory, file) = token_file();
    let rippling = Some(Config::fixture(&workspace, fake.origin.clone(), file));
    assert!(claim_due(&pool, &workspace).await.unwrap().is_none());
    for hours in [0, 169] {
        let (status, error) = scheduled_every(
            &state, &rippling, &operator, &workspace, "priya", hours, true,
        )
        .await
        .unwrap_err();
        assert_eq!(status, StatusCode::BAD_REQUEST, "{hours}");
        assert_eq!(error["error"], "invalid_schedule_interval");
    }
    assert!(claim_due(&pool, &workspace).await.unwrap().is_none());

    let (_, on) = scheduled_every(&state, &rippling, &operator, &workspace, "priya", 6, true)
        .await
        .unwrap();
    assert_eq!(on["schedule"], json!({"enabled": true, "intervalHours": 6}));
    assert!(on["nextRunAt"].is_string());
    assert!(claim_due(&pool, &workspace).await.unwrap().is_some());
    assert!(claim_due(&pool, &workspace).await.unwrap().is_none());

    let (_, off) = scheduled_every(&state, &rippling, &operator, &workspace, "priya", 6, false)
        .await
        .unwrap();
    assert_eq!(
        off["schedule"],
        json!({"enabled": false, "intervalHours": 6})
    );
    assert_eq!(off["nextRunAt"], Value::Null);
    sqlx::query("UPDATE rippling_check_schedules SET lease_until = NULL WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    assert!(claim_due(&pool, &workspace).await.unwrap().is_none());

    sqlx::query(
        "INSERT INTO connector_inventory
             (workspace_id, provider, resources, disconnected_by_member_id, disconnected_at,
              updated_by_member_id)
         VALUES ($1, 'rippling', ARRAY['rippling'], 'priya', statement_timestamp(), 'priya')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, error) = scheduled(&state, &rippling, &operator, &workspace, "priya", true)
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(error["error"], "connector_disconnected");
    let (_, connection) = shown(&state, &rippling, &operator).await.unwrap();
    assert_eq!(connection["disconnected"], true);
    assert_eq!(connection["nextRunAt"], Value::Null);
}

/// Both parameters live on the test's own Settings page with no default: unset stays undecided,
/// setting them controls evaluation on the next run, each recorded result keeps the values it was
/// judged with, and offline replay reproduces each run's own verdict after settings change.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn test_settings_control_rippling_evaluation_record_values_and_replay_independently() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let fake = FakeRippling::start().await;
    // One encrypted macOS laptop and one unencrypted Windows laptop, both recently synced.
    fake.set(
        "/devices/?limit=100",
        vec![Page::ok(listing(
            vec![
                device("dev-mac", "MACOS", Some(true), Some(1), ANA),
                device("dev-win", "WINDOWS", Some(false), Some(1), ANA),
            ],
            None,
        ))],
    );
    let (_directory, file) = token_file();
    let config = Config::fixture(&workspace, fake.origin.clone(), file);
    let deployment = app(&pool, None).layer(Extension(config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let other_operator =
        sign_in(&pool, &deployment, &other_workspace, "omar", Role::Operator).await;
    let rule = RULE.id;

    // Both settings start unset with no default on the test's page and on the connection view.
    let (status, detail) = get(&deployment, &format!("/api/test-catalog/{rule}"), &operator).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let settings = detail["settings"].as_array().unwrap();
    assert_eq!(settings.len(), 2);
    assert_eq!(settings[0]["key"], PLATFORMS_IN_SCOPE.key);
    assert_eq!(settings[0]["current"]["state"], "unset");
    assert_eq!(settings[0]["default"], Value::Null);
    assert_eq!(settings[1]["key"], MAX_DAYS_SINCE_MDM_SYNC.key);
    assert_eq!(settings[1]["current"]["state"], "unset");
    assert_eq!(settings[1]["default"], Value::Null);

    let (_, connection) = get(&deployment, "/api/connectors/rippling", &operator).await;
    assert_eq!(connection["parameters"]["platforms"], Value::Null);
    assert_eq!(connection["parameters"]["maxDaysSinceMdmSync"], Value::Null);

    // Run 1: both unset -> undecided (insufficient_evidence), recording both as unset.
    let run_body = json!({ "workspaceId": workspace, "memberId": "priya" });
    let (status, _) = post(
        &deployment,
        "/api/connectors/rippling/runs",
        &operator,
        run_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 1).await;
    let (_, after_unset) = get(&deployment, "/api/connectors/rippling", &operator).await;
    let unset_check = after_unset["latestRun"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(after_unset["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        after_unset["latestRun"]["assessment"]["missingParameters"],
        json!(["inScopePlatforms", "maxDaysSinceMdmSync"])
    );

    // Set only platforms (case-insensitive, deduplicated): sync window still unset -> undecided.
    let (status, saved) = put(
        &deployment,
        &format!("/api/test-catalog/{rule}/settings/{}", PLATFORMS_IN_SCOPE.key),
        &operator,
        json!({"state": "operator", "value": {"kind": "names", "names": ["WINDOWS", "macos", "MACOS"]}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(
        saved["settings"][0]["current"]["value"]["names"],
        json!(["macos", "windows"])
    );
    let (_, after_platforms) = get(&deployment, "/api/connectors/rippling", &operator).await;
    assert_eq!(
        after_platforms["parameters"]["platforms"],
        json!(["MACOS", "WINDOWS"])
    );
    assert_eq!(
        after_platforms["parameters"]["maxDaysSinceMdmSync"],
        Value::Null
    );

    let (status, _) = post(
        &deployment,
        "/api/connectors/rippling/runs",
        &operator,
        run_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 2).await;
    let (_, partial_set) = get(&deployment, "/api/connectors/rippling", &operator).await;
    assert_eq!(partial_set["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(
        partial_set["latestRun"]["assessment"]["missingParameters"],
        json!(["maxDaysSinceMdmSync"])
    );

    // Set sync window to 7 days -> Run 3 fails because Windows laptop is unencrypted.
    let (status, saved) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{rule}/settings/{}",
            MAX_DAYS_SINCE_MDM_SYNC.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let (status, _) = post(
        &deployment,
        "/api/connectors/rippling/runs",
        &operator,
        run_body.clone(),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 3).await;
    let (_, after_fail) = get(&deployment, "/api/connectors/rippling", &operator).await;
    let failed_check = after_fail["latestRun"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(after_fail["latestRun"]["outcome"], "failed");
    assert_eq!(after_fail["parameters"]["maxDaysSinceMdmSync"], 7);

    // Narrow platforms in scope to MACOS only -> Run 4 passes on the exact same company.
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{rule}/settings/{}",
            PLATFORMS_IN_SCOPE.key
        ),
        &operator,
        json!({"state": "operator", "value": {"kind": "names", "names": ["MACOS"]}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(
        &deployment,
        "/api/connectors/rippling/runs",
        &operator,
        run_body,
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 4).await;
    let (_, after_pass) = get(&deployment, "/api/connectors/rippling", &operator).await;
    let passed_check = after_pass["latestRun"]["checkId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(after_pass["latestRun"]["outcome"], "passed");

    // Every earlier result replays offline from its OWN recorded settings, never the live ones.
    for (check_id, expected_outcome, expected_platforms) in [
        (&unset_check, "insufficient_evidence", None),
        (
            &failed_check,
            "failed",
            Some(vec!["macos".to_owned(), "windows".to_owned()]),
        ),
        (&passed_check, "passed", Some(vec!["macos".to_owned()])),
    ] {
        let (bytes, digest) = export_check(&deployment, &operator, &workspace, check_id).await;
        let verified = crate::connector_contract::portable::verify_judged(
            &bytes[..],
            &digest,
            crate::test_catalog::replayable_rules(),
            &crate::test_catalog::replay_judges(),
        )
        .unwrap();
        assert_eq!(verified.outcome.as_str(), expected_outcome, "{check_id}");
        let recorded = open_compliance_connectors::test_settings::Settings::new(verified.settings);
        assert_eq!(
            recorded.names(PLATFORMS_IN_SCOPE.key),
            expected_platforms,
            "{check_id}"
        );
    }

    // Setting changes are recorded in Activity and isolated to the workspace.
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events
             WHERE workspace_id = $1 AND kind = 'test_setting_changed'
               AND test_rule_id = 'rippling.device-disk-encryption'",
            &workspace
        )
        .await,
        3
    );
    let (status, other_detail) = get(
        &deployment,
        &format!("/api/test-catalog/{rule}"),
        &other_operator,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{other_detail}");
    assert_eq!(other_detail["settings"][0]["current"]["state"], "unset");
    assert_eq!(other_detail["settings"][1]["current"]["state"], "unset");
}

/// Invalid Rippling test settings are refused with 400, only presets holding `test_settings` may
/// change them, and reviewers read no live workspace settings.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn rippling_test_settings_refuse_invalid_values_and_unauthorized_roles() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake = FakeRippling::start().await;
    fake.only_encrypted();
    let (_directory, file) = token_file();
    let config = Config::fixture(&workspace, fake.origin.clone(), file);
    let deployment = app(&pool, None).layer(Extension(config));
    let rule = RULE.id;

    let member_with = |id: &'static str, role: Role, presets: &'static [Preset]| {
        let pool = pool.clone();
        let deployment = deployment.clone();
        let workspace = workspace.clone();
        async move {
            let cookie = sign_in(&pool, &deployment, &workspace, id, role).await;
            if !presets.is_empty() {
                sqlx::query(
                    "UPDATE workspace_members SET presets = $3
                     WHERE workspace_id = $1 AND member_id = $2",
                )
                .bind(&workspace)
                .bind(id)
                .bind(presets)
                .execute(&pool)
                .await
                .unwrap();
            }
            cookie
        }
    };

    let admin = member_with("operator", Role::Operator, &[Preset::Administrator]).await;
    let manager = member_with("manager", Role::Operator, &[Preset::ComplianceManager]).await;
    let owner = member_with("owner", Role::Operator, &[Preset::ControlOwner]).await;
    let contributor = member_with("contributor", Role::Operator, &[Preset::Contributor]).await;
    let reviewer = member_with("reviewer", Role::Reviewer, &[]).await;
    let tester = member_with("tester", Role::Tester, &[]).await;
    let participant = member_with("participant", Role::Participant, &[]).await;

    // Administrator and compliance manager may save both settings.
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{rule}/settings/{}",
            PLATFORMS_IN_SCOPE.key
        ),
        &admin,
        json!({"state": "operator", "value": {"kind": "names", "names": ["MACOS"]}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = put(
        &deployment,
        &format!(
            "/api/test-catalog/{rule}/settings/{}",
            MAX_DAYS_SINCE_MDM_SYNC.key
        ),
        &manager,
        json!({"state": "operator", "value": {"kind": "days", "days": 14}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Roles and presets without test_settings are refused with 403.
    for (label, cookie) in [
        ("control_owner", &owner),
        ("contributor", &contributor),
        ("reviewer", &reviewer),
        ("tester", &tester),
        ("participant", &participant),
    ] {
        let (status, _) = put(
            &deployment,
            &format!(
                "/api/test-catalog/{rule}/settings/{}",
                PLATFORMS_IN_SCOPE.key
            ),
            cookie,
            json!({"state": "operator", "value": {"kind": "names", "names": ["WINDOWS"]}}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{label}");
    }

    // Invalid platform names, wrong kinds, and none on a days setting are refused with 400.
    for (key, body) in [
        (
            PLATFORMS_IN_SCOPE.key,
            json!({"state": "operator", "value": {"kind": "names", "names": ["LINUX"]}}),
        ),
        (
            PLATFORMS_IN_SCOPE.key,
            json!({"state": "operator", "value": {"kind": "names", "names": [" "]}}),
        ),
        (
            PLATFORMS_IN_SCOPE.key,
            json!({"state": "operator", "value": {"kind": "days", "days": 7}}),
        ),
        (
            MAX_DAYS_SINCE_MDM_SYNC.key,
            json!({"state": "operator", "value": {"kind": "names", "names": ["7"]}}),
        ),
        (MAX_DAYS_SINCE_MDM_SYNC.key, json!({"state": "none"})),
    ] {
        let (status, error) = put(
            &deployment,
            &format!("/api/test-catalog/{rule}/settings/{key}"),
            &admin,
            body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{key} {body}");
        assert_eq!(error["error"], "invalid_test_setting", "{key} {body}");
    }

    // Unknown parameter returns 404.
    let (status, _) = put(
        &deployment,
        &format!("/api/test-catalog/{rule}/settings/unknown_param"),
        &admin,
        json!({"state": "cleared"}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // A reviewer reading a shared check sees empty live settings on the test's page.
    let (status, _) = post(
        &deployment,
        "/api/connectors/rippling/runs",
        &admin,
        json!({ "workspaceId": workspace, "memberId": "operator" }),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 1).await;
    let check_id: String =
        sqlx::query_scalar("SELECT check_id FROM rippling_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    select_for_reviewer(&pool, &workspace, "reviewer", &check_id).await;
    let (status, detail) = get(&deployment, &format!("/api/test-catalog/{rule}"), &reviewer).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["settings"], json!([]));

    // Stored valid values remain untouched after refused attempts.
    let (_, connection) = get(&deployment, "/api/connectors/rippling", &admin).await;
    assert_eq!(
        connection["parameters"],
        json!({ "platforms": [Platform::Macos], "maxDaysSinceMdmSync": 14 })
    );
}

/// The shared device roster starts empty for a fresh workspace, stores a complete roster sorted
/// by device ID, lets a newer incomplete roster clear an older complete one, never lets an older
/// observation overwrite a newer one, and isolates workspaces from one another.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn device_roster_persistence_enforces_completeness_monotonicity_and_workspace_isolation() {
    use chrono::{Duration, TimeZone, Utc};
    use open_compliance_connectors::device_roster::{
        self, Device as RosterDevice, Platform as RosterPlatform, Roster as DeviceRoster,
    };

    let pool = pool().await;
    let ws_a = access::random_token().unwrap();
    let ws_b = access::random_token().unwrap();
    session(&pool, &ws_a, "priya", Role::Operator).await;
    session(&pool, &ws_b, "omar", Role::Operator).await;

    let mut conn = pool.acquire().await.unwrap();
    let fresh_a = device_roster::latest(&mut conn, &ws_a).await.unwrap();
    assert_eq!(fresh_a, None);
    let fresh_b = device_roster::latest(&mut conn, &ws_b).await.unwrap();
    assert_eq!(fresh_b, None);

    let t0 = Utc.with_ymd_and_hms(2026, 12, 7, 9, 0, 0).unwrap();
    let complete_a = DeviceRoster {
        as_of: t0,
        complete: true,
        devices: vec![
            RosterDevice {
                id: "dev-z".to_owned(),
                serial_number: Some("C02MAC999".to_owned()),
                hostname: Some("mac-z.corp.example".to_owned()),
                entra_device_id: None,
                platform: RosterPlatform::Macos,
                source_platform: Some("MACOS".to_owned()),
            },
            RosterDevice {
                id: "dev-a".to_owned(),
                serial_number: Some("WIN001".to_owned()),
                hostname: Some("win-a.corp.example".to_owned()),
                entra_device_id: Some("a1b2c3d4-0000-4000-8000-000000000001".to_owned()),
                platform: RosterPlatform::Windows,
                source_platform: Some("WINDOWS".to_owned()),
            },
            RosterDevice {
                id: "dev-m".to_owned(),
                serial_number: Some("IOS001".to_owned()),
                hostname: None,
                entra_device_id: None,
                platform: RosterPlatform::Ios,
                source_platform: Some("IOS".to_owned()),
            },
            RosterDevice {
                id: "dev-o".to_owned(),
                serial_number: None,
                hostname: None,
                entra_device_id: None,
                platform: RosterPlatform::Other,
                source_platform: None,
            },
        ],
    };
    device_roster::record(&mut conn, &ws_a, Provider::Rippling, &complete_a)
        .await
        .unwrap();

    let recorded_a = device_roster::latest(&mut conn, &ws_a)
        .await
        .unwrap()
        .expect("complete roster was not stored");
    assert_eq!(recorded_a.provider, Provider::Rippling);
    assert_eq!(recorded_a.roster.as_of, t0);
    assert!(recorded_a.roster.complete);
    let ids: Vec<&str> = recorded_a
        .roster
        .devices
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(ids, ["dev-a", "dev-m", "dev-o", "dev-z"]);
    assert_eq!(
        recorded_a.roster.devices[0].entra_device_id.as_deref(),
        Some("a1b2c3d4-0000-4000-8000-000000000001")
    );
    assert_eq!(
        recorded_a.roster.devices[3].hostname.as_deref(),
        Some("mac-z.corp.example")
    );
    let computer_ids: Vec<&str> = recorded_a
        .roster
        .computers()
        .unwrap()
        .into_iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(computer_ids, ["dev-a", "dev-z"]);

    // Workspace isolation: workspace B sees nothing from workspace A, and its own writes never
    // leak into workspace A.
    let isolated_b = device_roster::latest(&mut conn, &ws_b).await.unwrap();
    assert_eq!(isolated_b, None);
    let roster_b = DeviceRoster {
        as_of: t0 + Duration::hours(4),
        complete: true,
        devices: vec![RosterDevice {
            id: "dev-b".to_owned(),
            serial_number: Some("SN-B".to_owned()),
            hostname: None,
            entra_device_id: None,
            platform: RosterPlatform::Linux,
            source_platform: Some("LINUX".to_owned()),
        }],
    };
    device_roster::record(&mut conn, &ws_b, Provider::Rippling, &roster_b)
        .await
        .unwrap();
    let recorded_b = device_roster::latest(&mut conn, &ws_b)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(recorded_b.roster.devices.len(), 1);
    assert_eq!(recorded_b.roster.devices[0].id, "dev-b");
    let still_a = device_roster::latest(&mut conn, &ws_a)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still_a.roster.as_of, t0);
    assert_eq!(still_a.roster.devices.len(), 4);

    // A newer incomplete roster overwrites an earlier complete roster and clears devices.
    let t_inc = t0 + Duration::hours(1);
    let incomplete_a = DeviceRoster {
        as_of: t_inc,
        complete: false,
        devices: complete_a.devices.clone(),
    };
    device_roster::record(&mut conn, &ws_a, Provider::Rippling, &incomplete_a)
        .await
        .unwrap();
    let after_inc = device_roster::latest(&mut conn, &ws_a)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_inc.roster.as_of, t_inc);
    assert!(!after_inc.roster.complete);
    assert!(after_inc.roster.devices.is_empty());
    assert_eq!(after_inc.roster.computers(), None);

    // An older complete roster recorded late never overwrites the newer incomplete one.
    device_roster::record(&mut conn, &ws_a, Provider::Rippling, &complete_a)
        .await
        .unwrap();
    let still_inc = device_roster::latest(&mut conn, &ws_a)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(still_inc.roster.as_of, t_inc);
    assert!(!still_inc.roster.complete);
    assert!(still_inc.roster.devices.is_empty());

    // A newer complete roster replaces the incomplete one, and an older incomplete roster never
    // overwrites that newer complete roster.
    let t_newer = t0 + Duration::hours(3);
    let newer_a = DeviceRoster {
        as_of: t_newer,
        complete: true,
        devices: vec![RosterDevice {
            id: "dev-fresh".to_owned(),
            serial_number: Some("SN-FRESH".to_owned()),
            hostname: None,
            entra_device_id: None,
            platform: RosterPlatform::Macos,
            source_platform: Some("MACOS".to_owned()),
        }],
    };
    device_roster::record(&mut conn, &ws_a, Provider::Rippling, &newer_a)
        .await
        .unwrap();
    let older_inc = DeviceRoster {
        as_of: t0 + Duration::hours(2),
        complete: false,
        devices: Vec::new(),
    };
    device_roster::record(&mut conn, &ws_a, Provider::Rippling, &older_inc)
        .await
        .unwrap();
    let final_a = device_roster::latest(&mut conn, &ws_a)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(final_a.roster.as_of, t_newer);
    assert!(final_a.roster.complete);
    assert_eq!(final_a.roster.devices.len(), 1);
    assert_eq!(final_a.roster.devices[0].id, "dev-fresh");
}

/// Rippling runs persist managed active devices into the shared device roster without altering
/// Rippling's own check outcomes, and a later run whose device listing fails or reports unknown
/// management replaces that roster with an incomplete empty one.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn rippling_runs_persist_and_invalidate_the_shared_device_roster_without_changing_outcomes() {
    use super::test_support::{ENCRYPTED, NULL_STATE, PHONE, STALE_SYNC, UNENCRYPTED};
    use open_compliance_connectors::device_roster::{self, Platform as RosterPlatform};

    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeRippling::start().await;
    let (_directory, file) = token_file();
    seed_settings(&pool, &workspace, "priya", &parameters()).await;
    let rippling = Some(Config::fixture(&workspace, fake.origin.clone(), file));

    let mut conn = pool.acquire().await.unwrap();
    let before = device_roster::latest(&mut conn, &workspace).await.unwrap();
    assert_eq!(before, None);

    // Run 1: default Northwind fixture persists managed active devices without altering Rippling's
    // own disk encryption or leaver end-date check outcomes.
    let (status, _) = started(&state, &rippling, &operator, &workspace, "priya")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 1).await;

    let (_, connection) = shown(&state, &rippling, &operator).await.unwrap();
    assert_eq!(connection["latestRun"]["outcome"], "failed");
    assert_eq!(connection["latestRun"]["assessment"]["notEncrypted"], 1);
    assert_eq!(connection["health"], "verified");
    assert_eq!(
        end_date_checks(&state, &operator, &workspace).await,
        ["passed".to_owned()]
    );

    let first = device_roster::latest(&mut conn, &workspace)
        .await
        .unwrap()
        .expect("Rippling run recorded no device roster");
    assert_eq!(first.provider, Provider::Rippling);
    assert!(first.roster.complete);
    let ids: Vec<&str> = first
        .roster
        .devices
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(ids, [ENCRYPTED, NULL_STATE, PHONE, STALE_SYNC, UNENCRYPTED]);
    let computer_ids: Vec<&str> = first
        .roster
        .computers()
        .unwrap()
        .into_iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(
        computer_ids,
        [ENCRYPTED, NULL_STATE, STALE_SYNC, UNENCRYPTED]
    );
    let encrypted = first
        .roster
        .devices
        .iter()
        .find(|item| item.id == ENCRYPTED)
        .unwrap();
    assert_eq!(encrypted.serial_number.as_deref(), Some("SN-dev-encrypted"));
    assert_eq!(encrypted.hostname, None);
    assert_eq!(encrypted.entra_device_id, None);
    assert_eq!(encrypted.platform, RosterPlatform::Macos);
    assert_eq!(encrypted.source_platform.as_deref(), Some("MACOS"));
    let phone = first
        .roster
        .devices
        .iter()
        .find(|item| item.id == PHONE)
        .unwrap();
    assert_eq!(phone.platform, RosterPlatform::Ios);

    let stored_json: Value =
        sqlx::query_scalar("SELECT roster FROM device_rosters WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let stored_text = stored_json.to_string();
    assert!(!stored_text.contains(TOKEN));
    assert!(!stored_text.contains("must-never-be-read"));

    // Run 2: a failed /devices/ listing replaces the stored device roster with an incomplete empty
    // roster while the people roster remains complete.
    fake.set(
        "/devices/?limit=100",
        vec![Page::status(StatusCode::BAD_GATEWAY)],
    );
    let (status, _) = started(&state, &rippling, &operator, &workspace, "priya")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 2).await;

    let (_, after_error) = shown(&state, &rippling, &operator).await.unwrap();
    assert_eq!(after_error["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(after_error["health"], "degraded");

    let failed = device_roster::latest(&mut conn, &workspace)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(failed.provider, Provider::Rippling);
    assert!(!failed.roster.complete);
    assert!(failed.roster.devices.is_empty());
    assert_eq!(failed.roster.computers(), None);
    assert!(failed.roster.as_of > first.roster.as_of);
    assert!(common_roster(&pool, &workspace).await.roster.complete);

    // Run 3: a clean complete listing restores the device roster and passing check outcome.
    fake.only_encrypted();
    let (status, _) = started(&state, &rippling, &operator, &workspace, "priya")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 3).await;

    let (_, after_recovery) = shown(&state, &rippling, &operator).await.unwrap();
    assert_eq!(after_recovery["latestRun"]["outcome"], "passed");
    let recovered = device_roster::latest(&mut conn, &workspace)
        .await
        .unwrap()
        .unwrap();
    assert!(recovered.roster.complete);
    assert_eq!(recovered.roster.devices.len(), 1);
    assert_eq!(recovered.roster.devices[0].id, ENCRYPTED);

    // Run 4: a device whose management state is unreported fails closed into an incomplete empty
    // device roster rather than silently dropping the unknown device.
    let mut unknown_mgmt = device("dev-unknown-mgmt", "MACOS", Some(true), Some(1), ANA);
    unknown_mgmt["is_managed"] = Value::Null;
    fake.set(
        "/devices/?limit=100",
        vec![Page::ok(listing(
            vec![
                device(ENCRYPTED, "MACOS", Some(true), Some(1), ANA),
                unknown_mgmt,
            ],
            None,
        ))],
    );
    let (status, _) = started(&state, &rippling, &operator, &workspace, "priya")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 4).await;

    let after_unknown = device_roster::latest(&mut conn, &workspace)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after_unknown.provider, Provider::Rippling);
    assert!(!after_unknown.roster.complete);
    assert!(after_unknown.roster.devices.is_empty());
    assert!(after_unknown.roster.as_of > recovered.roster.as_of);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn rippling_disconnect_serializes_and_fences_in_flight_runs() {
    let pool = pool().await;
    let fake = FakeRippling::start().await;
    fake.only_encrypted();
    let (_dir, token_path) = token_file();
    crate::test_support::assert_mdm_disconnect_serializes_and_fences_runs(
        pool,
        crate::test_support::MdmRaceTarget::Rippling(fake.origin.clone(), token_path),
        |pool, workspace| async move {
            seed_settings(&pool, &workspace, "priya", &parameters()).await;
        },
    )
    .await;
}
