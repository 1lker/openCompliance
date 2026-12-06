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
    Config, claim_due, claim_now,
    routes::{configure_schedule, joiners_and_leavers, read, run_now},
    rules::Receipt,
    test_support::{ANA, CLEO, FakeRippling, Page, TOKEN, device, listing, parameters, token_file},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    connector_contract::Provider,
    route_guard_app::serving,
    test_catalog::tests::{app, get, post, sign_in},
};
use open_compliance_connectors::hr_roster::{self, Recorded, Status};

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
    .map_err(|(status, Json(error))| (status, body(error)))
}

async fn count(pool: &PgPool, sql: &str, workspace: &str) -> i64 {
    sqlx::query_scalar(sql)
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
        .map_err(|(status, _)| status)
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
    let rippling = Some(Config::fixture(
        &workspace,
        fake.origin.clone(),
        file.clone(),
        parameters(),
    ));
    // The same company, whose second page of workers fails.
    let broken = FakeRippling::start().await;
    broken.only_encrypted();
    broken.set(
        "/workers/?limit=100&cursor=page-2",
        vec![Page::status(StatusCode::BAD_GATEWAY)],
    );
    let stopping = Some(Config::fixture(
        &workspace,
        broken.origin.clone(),
        file,
        parameters(),
    ));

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
            }]
        } else {
            Vec::new()
        },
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
    let rippling = Some(Config::fixture(
        &workspace,
        fake.origin.clone(),
        file,
        parameters(),
    ));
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
    .map_err(|(status, _)| status)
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
    crate::connector_contract::portable::verify(
        &bytes[..],
        &digest,
        crate::test_catalog::replayable_rules(),
    )
    .unwrap();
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
    let config = Config::fixture(&workspace, fake.origin.clone(), file.clone(), parameters());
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

    let elsewhere = app(&pool, None);
    let (status, _) = post(
        &elsewhere,
        "/api/connectors/inventory/rippling/disconnect",
        &operator,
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
    let config = Config::fixture(&workspace, fake.origin.clone(), file, parameters());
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
    let rippling = Some(Config::fixture(
        &workspace,
        fake.origin.clone(),
        file,
        parameters(),
    ));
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
