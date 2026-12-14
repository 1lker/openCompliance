//! BambooHR router and database integration tests: full HTTP route contract, lease/disconnect
//! conflicts, role refusals, cross-workspace 404 byte-identical body isolation, single-active-HR
//! fail-closed conflict handling, ghost-row disconnect from `/connectors`, and BambooHR roster
//! feeding downstream leaver and people-linking checks. No test ever calls BambooHR.

use std::sync::Arc;

use axum::{
    Extension, Json,
    body::{Body, to_bytes},
    extract::{Query, State},
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use chrono::{Duration, NaiveDate, Utc};
use open_compliance_connectors::{
    connector_contract::{
        CoverageReason, Outcome as ContractOutcome, Provider, Target, google_directory, portable,
    },
    connector_inventory::store as inventory_store,
    hr_roster::{self, Latest, Person, Roster, Status},
    test_settings::{Settings, Value as SettingValue},
};
use open_compliance_google_workspace::{READ_SCOPE, Reading, users::User};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config, FixtureCredentials, RunError, Trigger, claim_due, claim_now, deadline,
    routes::{configure_schedule, joiners_and_leavers, read, run_now},
    rules::{RULE, Receipt},
    run,
    test_support::{API_KEY, BEN, CLEO, FakeBambooHr, Page, SUBDOMAIN, api_key_file, envelope},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    github_tests::{
        evaluate::Account as GitHubAccount,
        linked_people::{
            self as github_linked_people, OrganizationAccountsFacts as GitHubOrgAccounts,
        },
    },
    render_connector::rules as render_rules,
    route_guard_app::serving,
    test_catalog::tests::{app, post, sign_in},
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
type Bamboohr = Option<Arc<Config>>;

fn body<T: serde::Serialize>(value: T) -> Value {
    serde_json::to_value(value).unwrap()
}

async fn shown(state: &AppState, bamboohr: &Bamboohr, headers: &HeaderMap) -> Answer {
    serving(
        &state.access,
        Method::GET,
        "/connectors/bamboohr",
        read(
            State(state.clone()),
            bamboohr.clone().map(Extension),
            headers.clone(),
        ),
    )
    .await
    .map(|Json(connection)| (StatusCode::OK, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn listed(
    state: &AppState,
    bamboohr: &Bamboohr,
    headers: &HeaderMap,
    from: &str,
    to: &str,
) -> Answer {
    let period = serde_json::from_value(json!({ "from": from, "to": to })).unwrap();
    serving(
        &state.access,
        Method::GET,
        "/connectors/bamboohr/joiners-and-leavers",
        joiners_and_leavers(
            State(state.clone()),
            bamboohr.clone().map(Extension),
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
    bamboohr: &Bamboohr,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
) -> Answer {
    let request = serde_json::from_value(json!({ "workspaceId": workspace, "memberId": member }));
    serving(
        &state.access,
        Method::POST,
        "/connectors/bamboohr/runs",
        run_now(
            State(state.clone()),
            bamboohr.clone().map(Extension),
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
    bamboohr: &Bamboohr,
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
        "/connectors/bamboohr/schedule",
        configure_schedule(
            State(state.clone()),
            bamboohr.clone().map(Extension),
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
            "SELECT count(*) FROM bamboohr_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM bamboohr_check_schedules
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
    panic!("the BambooHR run did not record");
}

async fn disconnect_in_inventory(pool: &PgPool, workspace: &str, provider: Provider) {
    let mut tx = pool.begin().await.unwrap();
    open_compliance_connectors::connector_inventory::store::lock(
        &mut tx,
        workspace,
        provider,
        &[SUBDOMAIN.to_owned()],
        "priya",
    )
    .await
    .unwrap();
    open_compliance_connectors::connector_inventory::store::set_connected(
        &mut tx, workspace, provider, false, "priya",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

async fn reconnect_in_inventory(pool: &PgPool, workspace: &str, provider: Provider) {
    let mut tx = pool.begin().await.unwrap();
    open_compliance_connectors::connector_inventory::store::set_connected(
        &mut tx, workspace, provider, true, "priya",
    )
    .await
    .unwrap();
    tx.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bamboohr_routes_run_schedule_joiners_leavers_and_replay_offline() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeBambooHr::start().await;
    let (_dir, file) = api_key_file();
    let bamboohr = Some(Config::fixture(
        &workspace,
        SUBDOMAIN,
        fake.origin.clone(),
        FixtureCredentials::ApiKey(file),
    ));

    // Before first run: configured, subdomain, credentialSource, no latestRun/roster, 404 on period.
    let (_, before) = shown(&state, &bamboohr, &operator).await.unwrap();
    assert_eq!(before["configured"], true);
    assert_eq!(before["subdomain"], SUBDOMAIN);
    assert_eq!(before["credentialSource"], "api_key");
    assert_eq!(before["health"], "configured");
    assert_eq!(before["latestRun"], Value::Null);
    assert_eq!(before["roster"], Value::Null);
    assert!(
        before["scopes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|scope| scope["granted"].is_null())
    );
    assert_eq!(
        listed(&state, &bamboohr, &operator, "2026-01-01", "2026-03-31")
            .await
            .unwrap_err()
            .0,
        StatusCode::NOT_FOUND
    );

    // Start manual run -> 202 Accepted.
    let (status, running) = started(&state, &bamboohr, &operator, &workspace, "priya")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(running["running"], true);
    recorded_run(&pool, &workspace, 1).await;

    // Read connection after run: passed, verified, employee scope granted, optional scopes null.
    let (_, connection) = shown(&state, &bamboohr, &operator).await.unwrap();
    let run = &connection["latestRun"];
    assert_eq!(run["outcome"], "passed");
    assert_eq!(run["trigger"], "manual");
    assert_eq!(run["failure"], Value::Null);
    assert_eq!(connection["health"], "verified");
    assert_eq!(connection["roster"]["complete"], true);
    assert_eq!(connection["roster"]["people"].as_array().unwrap().len(), 3);
    let scopes = connection["scopes"].as_array().unwrap();
    assert_eq!(scopes.len(), 5);
    assert_eq!(scopes[0]["scope"], "employee");
    assert_eq!(scopes[0]["granted"], true);
    assert!(scopes[1..].iter().all(|s| s["granted"].is_null()));

    // Verify stored receipt replays offline (Receipt::replay + rules::roster).
    let stored: Value =
        sqlx::query_scalar("SELECT receipt FROM bamboohr_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    let receipt: Receipt = serde_json::from_value(stored.clone()).unwrap();
    assert_eq!(receipt.replay(), Some(receipt.assessment.outcome));
    assert_eq!(body(receipt.assessment.outcome), run["outcome"]);

    // Verify exported connector check replays offline via portable::verify(..., replayable_rules()).
    let check_id = run["checkId"].as_str().unwrap().to_owned();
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
    let exported_bytes = to_bytes(exported.into_body(), usize::MAX).await.unwrap();
    let replayed = portable::verify(
        &exported_bytes[..],
        &digest,
        crate::test_catalog::replayable_rules(),
    )
    .unwrap();
    assert_eq!(replayed.outcome.as_str(), "passed");
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM connector_check_records
             WHERE workspace_id = $1 AND rule_id = 'bamboohr.roster-complete'",
            &workspace,
        )
        .await,
        1
    );
    assert_eq!(RULE.id, "bamboohr.roster-complete");

    // Joiners and leavers: 200 on valid range, 400 on inverted range.
    let (_, period) = listed(&state, &bamboohr, &operator, "2026-01-01", "2026-03-31")
        .await
        .unwrap();
    assert_eq!(period["joiners"].as_array().unwrap().len(), 1);
    assert_eq!(period["joiners"][0]["id"], BEN);
    assert_eq!(period["leavers"].as_array().unwrap().len(), 1);
    assert_eq!(period["leavers"][0]["id"], CLEO);
    assert_eq!(
        listed(&state, &bamboohr, &operator, "2026-03-31", "2026-01-01")
            .await
            .unwrap_err()
            .0,
        StatusCode::BAD_REQUEST
    );

    // Schedule: invalid interval -> 400; valid interval -> 200 and records Activity event.
    assert_eq!(
        scheduled(&state, &bamboohr, &operator, &workspace, "priya", 0, true)
            .await
            .unwrap_err()
            .0,
        StatusCode::BAD_REQUEST
    );
    let (_, saved) = scheduled(&state, &bamboohr, &operator, &workspace, "priya", 24, true)
        .await
        .unwrap();
    assert_eq!(saved["schedule"]["intervalHours"], 24);
    assert_eq!(saved["schedule"]["enabled"], true);
    assert!(saved["nextRunAt"].is_string());

    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events WHERE workspace_id = $1
               AND kind IN ('bamboohr_collected', 'bamboohr_schedule_configured')",
            &workspace,
        )
        .await,
        2
    );

    // Confirm zero API key or PII leakage anywhere.
    for text in [
        connection.to_string(),
        stored.to_string(),
        saved.to_string(),
        String::from_utf8_lossy(&exported_bytes).into_owned(),
    ] {
        assert!(!text.contains(API_KEY));
        assert!(!text.contains("personal-never-store@example.com"));
        assert!(!text.contains("000-00-0000"));
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn empty_listing_in_progress_lease_and_disconnected_connector_return_expected_409_conflicts()
{
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeBambooHr::start().await;
    fake.set(None, vec![Page::ok(envelope(Vec::new(), 0, None))]);
    let (_dir, file) = api_key_file();
    let bamboohr = Some(Config::fixture(
        &workspace,
        SUBDOMAIN,
        fake.origin.clone(),
        FixtureCredentials::ApiKey(file),
    ));

    // Empty listing records InsufficientEvidence + roster_complete = false -> joiners-and-leavers 409.
    started(&state, &bamboohr, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 1).await;
    let (_, conn) = shown(&state, &bamboohr, &operator).await.unwrap();
    assert_eq!(conn["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(conn["roster"]["complete"], false);
    let (status, err) = listed(&state, &bamboohr, &operator, "2026-01-01", "2026-12-31")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "roster_incomplete");

    // Active lease -> POST /runs returns 409 bamboohr_run_in_progress.
    {
        let mut conn = pool.acquire().await.unwrap();
        let claim = claim_now(&mut conn, &workspace).await.unwrap();
        assert!(claim.is_some());
    }
    let (status, err) = started(&state, &bamboohr, &operator, &workspace, "priya")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "bamboohr_run_in_progress");

    // Clear lease, disconnect in connector_inventory -> 409 connector_disconnected on run & enable schedule.
    sqlx::query("UPDATE bamboohr_check_schedules SET lease_until = NULL WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    disconnect_in_inventory(&pool, &workspace, Provider::Bamboohr).await;

    let (status, err) = started(&state, &bamboohr, &operator, &workspace, "priya")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "connector_disconnected");

    let (status, err) = scheduled(&state, &bamboohr, &operator, &workspace, "priya", 12, true)
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "connector_disconnected");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn non_operators_are_refused_and_cross_workspace_404_bodies_are_byte_identical() {
    let pool = pool().await;
    let state = app_state(&pool);
    let owner = access::random_token().unwrap();
    let other = access::random_token().unwrap();
    let fake = FakeBambooHr::start().await;
    let (_dir, file) = api_key_file();
    let bamboohr = Config::fixture(
        &owner,
        SUBDOMAIN,
        fake.origin.clone(),
        FixtureCredentials::ApiKey(file),
    );

    // Non-operator roles get 403 role_not_allowed on all 4 routes.
    let bamboohr_opt = Some(bamboohr.clone());
    for (member, role) in [
        ("rahul", Role::Reviewer),
        ("tomas", Role::Tester),
        ("ines", Role::Participant),
    ] {
        let headers = session(&pool, &owner, member, role).await;
        for answer in [
            shown(&state, &bamboohr_opt, &headers).await,
            listed(&state, &bamboohr_opt, &headers, "2026-01-01", "2026-03-31").await,
            started(&state, &bamboohr_opt, &headers, &owner, member).await,
            scheduled(&state, &bamboohr_opt, &headers, &owner, member, 24, true).await,
        ] {
            let (status, err) = answer.unwrap_err();
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(err["error"], "role_not_allowed");
        }
    }

    // Cross-workspace 404 byte-identical body check through the real router.
    let router_with = app(&pool, None).layer(Extension(bamboohr));
    let router_without = app(&pool, None);
    let other_cookie = sign_in(&pool, &router_with, &other, "alex", Role::Operator).await;

    let raw_request = |method: Method, uri: &str, body_opt: Option<Value>| {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header(header::COOKIE, &other_cookie)
            .header(header::ORIGIN, ROUTER_ORIGIN);
        let body = match body_opt {
            Some(v) => {
                req = req.header(header::CONTENT_TYPE, "application/json");
                Body::from(v.to_string())
            }
            None => Body::empty(),
        };
        req.body(body).unwrap()
    };

    let cases = [
        (
            Method::GET,
            "/api/connectors/bamboohr/joiners-and-leavers?from=2026-01-01&to=2026-03-31",
            None,
        ),
        (
            Method::POST,
            "/api/connectors/bamboohr/runs",
            Some(json!({ "workspaceId": other, "memberId": "alex" })),
        ),
        (
            Method::POST,
            "/api/connectors/bamboohr/schedule",
            Some(json!({
                "workspaceId": other,
                "memberId": "alex",
                "intervalHours": 24,
                "enabled": true
            })),
        ),
    ];

    for (method, path, payload) in cases {
        let res_with = router_with
            .clone()
            .oneshot(raw_request(method.clone(), path, payload.clone()))
            .await
            .unwrap();
        let res_without = router_without
            .clone()
            .oneshot(raw_request(method, path, payload))
            .await
            .unwrap();
        assert_eq!(res_with.status(), StatusCode::NOT_FOUND, "{path}");
        assert_eq!(res_without.status(), StatusCode::NOT_FOUND, "{path}");
        let bytes_with = to_bytes(res_with.into_body(), usize::MAX).await.unwrap();
        let bytes_without = to_bytes(res_without.into_body(), usize::MAX).await.unwrap();
        assert_eq!(bytes_with, bytes_without, "404 body mismatch on {path}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn multi_provider_hr_roster_composes_active_sources_and_feeds_downstream_checks() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;

    // 1. Seed a legacy active Rippling roster row in hr_rosters (simulating Rippling env vars
    //    having been removed without first clicking Disconnect — the ghost-row case).
    let older_time = Utc::now() - Duration::hours(2);
    let rippling_roster = Roster {
        as_of: older_time,
        complete: true,
        people: vec![Person {
            id: "wkr-rippling-1".to_owned(),
            status: Status::Leaver,
            source_status: "TERMINATED".to_owned(),
            start_date: Some(NaiveDate::from_ymd_opt(2023, 1, 10).unwrap()),
            end_date: Some(NaiveDate::from_ymd_opt(2026, 1, 15).unwrap()),
            work_email: Some("rippling-leaver@northwind.example".to_owned()),
            manager_id: None,
            department: Some("Ops".to_owned()),
            title: Some("Analyst".to_owned()),
            sources: Vec::new(),
            country: None,
            candidate_id: None,
            screening: None,
        }],
        sources: Vec::new(),
        conflicts: Vec::new(),
    };
    {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::record(&mut conn, &workspace, Provider::Rippling, &rippling_roster)
            .await
            .unwrap();
    }

    // 2. Run BambooHR connector -> records a complete BambooHR roster alongside the Rippling row.
    let fake = FakeBambooHr::start().await;
    let (_dir, file) = api_key_file();
    let bamboohr_cfg = Config::fixture(
        &workspace,
        SUBDOMAIN,
        fake.origin.clone(),
        FixtureCredentials::ApiKey(file),
    );
    let bamboohr = Some(Arc::clone(&bamboohr_cfg));
    started(&state, &bamboohr, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 1).await;

    // 3. Two non-disconnected HR providers -> hr_roster::latest composes both into Latest::One
    //    using the oldest as_of and namespaced IDs with per-person source provenance.
    let composed = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    let recorded_multi = composed
        .single()
        .expect("two active HR providers compose into one roster");
    assert_eq!(
        recorded_multi.providers(),
        vec![Provider::Bamboohr, Provider::Rippling]
    );
    assert_eq!(recorded_multi.source_label(), "BambooHR and Rippling");
    assert_eq!(recorded_multi.source_slugs(), "bamboohr,rippling");
    assert!(recorded_multi.roster.complete);
    assert_eq!(recorded_multi.roster.as_of, older_time);
    assert!(recorded_multi.roster.conflicts.is_empty());
    assert!(
        recorded_multi
            .roster
            .people
            .iter()
            .any(|p| p.id == format!("bamboohr:{CLEO}") && p.status == Status::Leaver)
    );
    assert!(
        recorded_multi
            .roster
            .people
            .iter()
            .any(|p| p.id == "rippling:wkr-rippling-1" && p.status == Status::Leaver)
    );

    // 4. Both leaver checks (Google Workspace) AND people-linking checks (GitHub and Render)
    //    evaluate the composed multi-HR roster cleanly.
    let now = Utc::now();
    let run = google_directory::Run {
        workspace: &workspace,
        customer: "C01northwind",
        granted: &[READ_SCOPE.to_owned()],
        started_at: now - Duration::seconds(5),
        finished_at: now,
    };
    let settings = Settings::defaults(google_directory::LEAVERS_PARAMETERS.parameters)
        .with(
            google_directory::LEAVER_GRACE_DAYS.key,
            SettingValue::Days { days: 1 },
        )
        .with(
            google_directory::MAX_ROSTER_AGE_DAYS.key,
            SettingValue::Days { days: 7 },
        );
    let active_cleo_user = User {
        user_id: "google-u-cleo".to_owned(),
        customer_id: "C01northwind".to_owned(),
        super_admin: false,
        suspended: false,
        archived: false,
        enrolled: true,
        enforced: true,
        primary_email: Some("cleo@northwind.example".to_owned()),
        aliases: Vec::new(),
        non_editable_aliases: Vec::new(),
        name: None,
        org_unit_path: Some("/Engineering".to_owned()),
        last_login_time: None,
    };
    let failing_reading = Reading {
        users: Ok(vec![active_cleo_user.clone()]),
        policies: Ok(Vec::new()),
    };
    let google_multi =
        google_directory::leavers_result(&run, &failing_reading, &composed, &settings);
    assert_eq!(google_multi.outcome(), ContractOutcome::Failed);
    let google_multi_json = serde_json::to_string(&google_multi).unwrap();
    assert!(google_multi_json.contains("BambooHR and Rippling"));
    assert!(google_multi_json.contains("cleo@northwind.example"));
    assert!(google_multi_json.contains("rippling-leaver@northwind.example"));

    // Connected-but-uncollected 3rd HR connector in connector_inventory fails closed naming Deel.
    sqlx::query(
        "INSERT INTO connector_inventory
             (workspace_id, provider, resources, updated_by_member_id)
         VALUES ($1, 'deel', ARRAY['workers'], 'priya')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let with_uncollected_deel = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    let inc = with_uncollected_deel
        .single()
        .expect("connected uncollected HR provider produces incomplete composed roster");
    assert!(!inc.roster.complete);
    assert!(inc.roster.people.is_empty());
    assert_eq!(inc.incomplete_providers(), vec![Provider::Deel]);
    let google_uncollected =
        google_directory::leavers_result(&run, &failing_reading, &with_uncollected_deel, &settings);
    assert_eq!(
        google_uncollected.outcome(),
        ContractOutcome::InsufficientEvidence
    );
    assert_eq!(
        google_uncollected.collection().coverage.reasons(),
        &[CoverageReason::SourceUnavailable]
    );
    assert!(
        serde_json::to_string(&google_uncollected)
            .unwrap()
            .contains("Deel")
    );
    sqlx::query("DELETE FROM connector_inventory WHERE workspace_id = $1 AND provider = 'deel'")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();

    // GitHub accounts-linked-to-people evaluates the composed multi-HR roster cleanly.
    let gh_accounts = GitHubOrgAccounts {
        members: Ok(vec![GitHubAccount {
            id: 10,
            login: "ana-dev".to_owned(),
        }]),
        outside_collaborators: Ok(Vec::new()),
        invitations: Ok(Vec::new()),
    };
    let gh_settings = Settings::defaults(github_linked_people::PARAMETERS.parameters)
        .with(
            github_linked_people::ACCOUNT_LINKS.key,
            SettingValue::Names {
                names: vec!["ana-dev:ana@northwind.example".to_owned()],
            },
        )
        .with(
            github_linked_people::APPROVED_SERVICE_ACCOUNTS.key,
            SettingValue::Names { names: Vec::new() },
        )
        .with(
            github_linked_people::LEAVER_GRACE_DAYS.key,
            SettingValue::Days { days: 1 },
        );
    let gh_multi = github_linked_people::result(
        &workspace,
        Target {
            id: "1".to_owned(),
            name: "northwind".to_owned(),
        },
        &gh_accounts,
        &composed,
        &gh_settings,
        now - Duration::seconds(5),
        now,
    );
    assert_eq!(gh_multi.outcome(), ContractOutcome::Passed);

    // Render render-members-linked-to-people evaluates the composed multi-HR roster cleanly.
    let mut render_inputs = render_rules::Inputs::empty_for_test(
        now,
        render_rules::Plan::Scale,
        render_rules::Parameters {
            leaver_grace_days: Some(1),
            approved_external_emails: Some(Vec::new()),
            ..render_rules::Parameters::default()
        },
    );
    render_inputs.owner = Some(render_rules::Owner {
        id: "tea-northwind".to_owned(),
        name: "Northwind".to_owned(),
        email: Some("ops@northwind.example".to_owned()),
        owner_type: "team".to_owned(),
        two_factor_auth_enabled: None,
        ip_allow_list: None,
    });
    render_inputs.members = vec![render_rules::TeamMember {
        user_id: "usr-ana".to_owned(),
        email: "ana@northwind.example".to_owned(),
        name: "Ana".to_owned(),
        workspace_role: "admin".to_owned(),
        status: Some("active".to_owned()),
        mfa_enabled: Some(true),
    }];
    render_inputs.hr_roster = Some(recorded_multi.roster.clone());
    render_inputs.hr_roster_provider = Some(recorded_multi.provider);
    let render_results =
        render_rules::evaluate_all_for_test(&render_inputs, now - Duration::seconds(5), now);
    let render_linked = render_results
        .iter()
        .find(|result| result.collection().rule.id == "render-members-linked-to-people")
        .unwrap();
    assert_eq!(render_linked.outcome(), ContractOutcome::Passed);

    // 5. Clear the ghost Rippling row from the screen through the real HTTP connector inventory
    //    router (with ONLY BambooHR configured — no Rippling Extension mounted).
    let router = app(&pool, None).layer(Extension(bamboohr_cfg));
    let cookie = sign_in(&pool, &router, &workspace, "priya", Role::Operator).await;
    let other_cookie = sign_in(&pool, &router, &other_workspace, "alex", Role::Operator).await;

    let inv_get = router
        .clone()
        .oneshot(
            Request::get("/api/connectors/inventory")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(inv_get.status(), StatusCode::OK);
    let inv_body: Value =
        serde_json::from_slice(&to_bytes(inv_get.into_body(), usize::MAX).await.unwrap()).unwrap();
    let connectors = inv_body["connectors"].as_array().unwrap();
    let ghost_rippling = connectors
        .iter()
        .find(|item| item["provider"] == "rippling")
        .expect("unconfigured Rippling with active hr_rosters row must appear on /connectors");
    assert_eq!(ghost_rippling["collection"], "connected");
    assert!(connectors.iter().any(|item| item["provider"] == "bamboohr"));

    // Cross-workspace disconnect of the ghost Rippling row answers 404.
    let cross_res = router
        .clone()
        .oneshot(
            Request::post("/api/connectors/inventory/rippling/disconnect")
                .header(header::COOKIE, &other_cookie)
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cross_res.status(), StatusCode::NOT_FOUND);

    // Reconnecting an unconfigured ghost HR provider answers 404 (never reconnects without settings).
    let reconnect_before = router
        .clone()
        .oneshot(
            Request::post("/api/connectors/inventory/rippling/reconnect")
                .header(header::COOKIE, &cookie)
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reconnect_before.status(), StatusCode::NOT_FOUND);

    // Disconnecting the ghost Rippling row succeeds, returns collection == "not_configured"
    // (preventing a broken Reconnect action) with disconnected metadata populated.
    let disconnect_res = router
        .clone()
        .oneshot(
            Request::post("/api/connectors/inventory/rippling/disconnect")
                .header(header::COOKIE, &cookie)
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disconnect_res.status(), StatusCode::OK);
    let disconnected_body: Value = serde_json::from_slice(
        &to_bytes(disconnect_res.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(disconnected_body["connector"]["provider"], "rippling");
    assert_eq!(
        disconnected_body["connector"]["collection"],
        "not_configured"
    );
    assert!(disconnected_body["connector"]["disconnected"]["at"].is_string());

    // Subsequent /reconnect still returns 404, and /inventory no longer lists the cleared ghost row.
    let reconnect_after = router
        .clone()
        .oneshot(
            Request::post("/api/connectors/inventory/rippling/reconnect")
                .header(header::COOKIE, &cookie)
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reconnect_after.status(), StatusCode::NOT_FOUND);

    let inv_after = router
        .clone()
        .oneshot(
            Request::get("/api/connectors/inventory")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(inv_after.status(), StatusCode::OK);
    let inv_after_body: Value =
        serde_json::from_slice(&to_bytes(inv_after.into_body(), usize::MAX).await.unwrap())
            .unwrap();
    assert!(
        !inv_after_body["connectors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["provider"] == "rippling")
    );

    // 6. Now only BambooHR is active -> hr_roster::latest returns Latest::One(BambooHR), and both
    //    leaver checks (Google Workspace) and people-linking checks (GitHub) succeed.
    let latest_bamboohr = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    let recorded_bamboohr = latest_bamboohr
        .single()
        .expect("single active BambooHR roster after disconnecting Rippling");
    assert_eq!(recorded_bamboohr.provider, Provider::Bamboohr);
    assert!(recorded_bamboohr.roster.complete);
    assert!(
        recorded_bamboohr
            .roster
            .people
            .iter()
            .any(|p| p.id == CLEO && p.status == Status::Leaver)
    );

    let failed_check =
        google_directory::leavers_result(&run, &failing_reading, &latest_bamboohr, &settings);
    assert_eq!(failed_check.outcome(), ContractOutcome::Failed);
    let failed_text = serde_json::to_string(&failed_check).unwrap();
    assert!(failed_text.contains("BambooHR"));
    assert!(failed_text.contains("cleo@northwind.example"));

    let mut suspended_cleo = active_cleo_user;
    suspended_cleo.suspended = true;
    let passing_reading = Reading {
        users: Ok(vec![suspended_cleo]),
        policies: Ok(Vec::new()),
    };
    let passed_check =
        google_directory::leavers_result(&run, &passing_reading, &latest_bamboohr, &settings);
    assert_eq!(passed_check.outcome(), ContractOutcome::Passed);

    let gh_passed = github_linked_people::result(
        &workspace,
        Target {
            id: "1".to_owned(),
            name: "northwind".to_owned(),
        },
        &gh_accounts,
        &latest_bamboohr,
        &gh_settings,
        now - Duration::seconds(5),
        now,
    );
    assert_eq!(gh_passed.outcome(), ContractOutcome::Passed);
    assert!(
        serde_json::to_string(&gh_passed)
            .unwrap()
            .contains("BambooHR")
    );

    // 7. Disconnecting BambooHR leaves no active HR source (never resurrects disconnected Rippling).
    disconnect_in_inventory(&pool, &workspace, Provider::Bamboohr).await;
    let none_active = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    assert_eq!(none_active, Latest::None);

    // 8. Reconnecting BambooHR without a fresh run stays fenced out (`Latest::None` — never
    //    resurrects the pre-disconnect roster), and recording a fresh BambooHR roster restores
    //    `Latest::One(BambooHR)`.
    reconnect_in_inventory(&pool, &workspace, Provider::Bamboohr).await;
    let fenced = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    assert_eq!(fenced, Latest::None);

    {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::record(
            &mut conn,
            &workspace,
            Provider::Bamboohr,
            &recorded_bamboohr.roster,
        )
        .await
        .unwrap();
    }
    let restored = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    assert_eq!(
        restored.single().map(|recorded| recorded.provider),
        Some(Provider::Bamboohr)
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn configured_uncollected_hr_provider_fails_closed_before_first_inventory_row() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let _operator = session(&pool, &workspace, "priya", Role::Operator).await;

    let _configured =
        hr_roster::scope_configured_for_workspace(&workspace, [Provider::Bamboohr, Provider::Deel]);

    // Neither configured provider has collected yet -> Latest::None.
    let before_any = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    assert_eq!(before_any, Latest::None);

    // Record a complete BambooHR roster while Deel has neither an hr_rosters row nor a
    // connector_inventory row -> hr_roster::latest must fail closed naming Deel.
    let bhr_roster = Roster {
        as_of: Utc::now() - Duration::minutes(10),
        complete: true,
        people: vec![Person {
            id: "bhr-1".to_owned(),
            status: Status::Active,
            source_status: "Active".to_owned(),
            start_date: Some(NaiveDate::from_ymd_opt(2025, 1, 10).unwrap()),
            end_date: None,
            work_email: Some("ana@northwind.example".to_owned()),
            manager_id: None,
            department: Some("Engineering".to_owned()),
            title: Some("Engineer".to_owned()),
            sources: Vec::new(),
            country: None,
            candidate_id: None,
            screening: None,
        }],
        sources: Vec::new(),
        conflicts: Vec::new(),
    };
    {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::record(&mut conn, &workspace, Provider::Bamboohr, &bhr_roster)
            .await
            .unwrap();
    }

    let partial = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    let rec = partial
        .single()
        .expect("configured uncollected Deel alongside BambooHR must fail closed");
    assert!(!rec.roster.complete);
    assert!(rec.roster.people.is_empty());
    assert_eq!(rec.providers(), vec![Provider::Bamboohr, Provider::Deel]);
    assert_eq!(rec.incomplete_providers(), vec![Provider::Deel]);
    assert!(hr_roster::incomplete_roster_detail(rec).contains("Deel"));

    // Explicitly disconnecting Deel in connector_inventory clears the uncollected failure even
    // while Deel stays configured in deployment settings.
    disconnect_in_inventory(&pool, &workspace, Provider::Deel).await;
    let recovered = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    let rec = recovered
        .single()
        .expect("BambooHR-only roster after disconnecting configured Deel");
    assert_eq!(rec.provider, Provider::Bamboohr);
    assert!(rec.roster.complete);
    assert!(rec.roster.sources.is_empty());
    assert_eq!(rec.roster.people.len(), 1);
}

const TX_WAIT_SQL: &str = "SELECT EXISTS (SELECT 1 FROM pg_locks h JOIN pg_locks w
    ON w.locktype = h.locktype AND w.transactionid = h.transactionid
    WHERE h.pid = $1 AND h.locktype = 'transactionid' AND h.granted AND NOT w.granted)";

const HR_ROSTER_WAIT_SQL: &str = "SELECT EXISTS (SELECT 1 FROM pg_locks w,
    LATERAL (SELECT hashtextextended(
        jsonb_build_array('hr-roster'::text, $1::text, $2::text)::text, 0) AS k) l
    WHERE w.locktype = 'advisory' AND NOT w.granted
      AND w.database = (SELECT oid FROM pg_database WHERE datname = current_database())
      AND w.classid = ((l.k >> 32) & 4294967295)::oid AND w.objid = (l.k & 4294967295)::oid)";

async fn wait_for_tx_lock<T>(pool: &PgPool, task: &tokio::task::JoinHandle<T>, pid: i32) -> bool {
    for _ in 0..200 {
        let waited: bool = sqlx::query_scalar(TX_WAIT_SQL)
            .bind(pid)
            .fetch_one(pool)
            .await
            .unwrap();
        if waited || task.is_finished() {
            return waited;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("task neither waited on transaction lock nor finished");
}

async fn wait_for_hr_roster_lock<T>(
    pool: &PgPool,
    task: &tokio::task::JoinHandle<T>,
    workspace: &str,
) -> bool {
    for _ in 0..200 {
        let waited: bool = sqlx::query_scalar(HR_ROSTER_WAIT_SQL)
            .bind(workspace)
            .bind(Provider::Bamboohr.as_str())
            .fetch_one(pool)
            .await
            .unwrap();
        if waited || task.is_finished() {
            return waited;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    panic!("task neither waited on hr-roster lock nor finished");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bamboohr_in_flight_run_serializes_first_disconnect_and_fences_disconnect_reconnect() {
    let pool = pool().await;
    let fake = FakeBambooHr::start().await;
    let (_dir, file) = api_key_file();

    // Race A1: first-ever disconnect vs in-flight run commit paused on lock_claim before write_run.
    {
        let workspace = access::random_token().unwrap();
        let cfg = Config::fixture(
            &workspace,
            SUBDOMAIN,
            fake.origin.clone(),
            FixtureCredentials::ApiKey(file.clone()),
        );
        let router = app(&pool, None).layer(Extension(Arc::clone(&cfg)));
        let cookie = sign_in(&pool, &router, &workspace, "priya", Role::Operator).await;

        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM connector_inventory WHERE workspace_id = $1 AND provider = 'bamboohr'",
                &workspace,
            )
            .await,
            0
        );
        let claim = {
            let mut tx = pool.begin().await.unwrap();
            let claim = claim_now(&mut tx, &workspace).await.unwrap().unwrap();
            tx.commit().await.unwrap();
            claim
        };
        let mut hold = pool.begin().await.unwrap();
        let hold_pid: i32 = sqlx::query_scalar(
            "SELECT pg_backend_pid() FROM bamboohr_check_schedules
             WHERE workspace_id = $1 FOR UPDATE",
        )
        .bind(&workspace)
        .fetch_one(&mut *hold)
        .await
        .unwrap();

        let commit_task = {
            let pool = pool.clone();
            let cfg = Arc::clone(&cfg);
            tokio::spawn(async move {
                run(
                    &pool,
                    &cfg,
                    &claim,
                    deadline(),
                    Trigger::Manual,
                    Some("priya"),
                )
                .await
            })
        };
        assert!(wait_for_tx_lock(&pool, &commit_task, hold_pid).await);
        assert!(!commit_task.is_finished());

        let disc = {
            let router = router.clone();
            let cookie = cookie.clone();
            tokio::spawn(async move {
                post(
                    &router,
                    "/api/connectors/inventory/bamboohr/disconnect",
                    &cookie,
                    json!({}),
                )
                .await
            })
        };
        let disc_waited = wait_for_hr_roster_lock(&pool, &disc, &workspace).await;
        hold.rollback().await.unwrap();

        let (disc_status, disc_body) = disc.await.unwrap();
        assert_eq!(disc_status, StatusCode::OK, "{disc_body}");
        assert!(commit_task.await.unwrap().is_ok());
        assert!(disc_waited, "disconnect did not wait on hr-roster lock");

        // Pre-disconnect hr_rosters row stays fenced out across disconnect and reconnect.
        let mut conn = pool.acquire().await.unwrap();
        assert_eq!(
            hr_roster::latest(&mut conn, &workspace).await.unwrap(),
            Latest::None
        );
        let (reconn_status, reconn_body) = post(
            &router,
            "/api/connectors/inventory/bamboohr/reconnect",
            &cookie,
            json!({}),
        )
        .await;
        assert_eq!(reconn_status, StatusCode::OK, "{reconn_body}");
        assert_eq!(
            hr_roster::latest(&mut conn, &workspace).await.unwrap(),
            Latest::None
        );
    }

    // Race A2: uncommitted first-ever disconnect enters first vs concurrent run commit.
    {
        let workspace = access::random_token().unwrap();
        let cfg = Config::fixture(
            &workspace,
            SUBDOMAIN,
            fake.origin.clone(),
            FixtureCredentials::ApiKey(file.clone()),
        );
        let router = app(&pool, None).layer(Extension(Arc::clone(&cfg)));
        let _cookie = sign_in(&pool, &router, &workspace, "priya", Role::Operator).await;

        let claim = {
            let mut tx = pool.begin().await.unwrap();
            let claim = claim_now(&mut tx, &workspace).await.unwrap().unwrap();
            tx.commit().await.unwrap();
            claim
        };
        let mut tx = pool.begin().await.unwrap();
        hr_roster::lock(&mut tx, &workspace, Provider::Bamboohr)
            .await
            .unwrap();
        inventory_store::lock(
            &mut tx,
            &workspace,
            Provider::Bamboohr,
            &[SUBDOMAIN.to_owned()],
            "priya",
        )
        .await
        .unwrap();
        inventory_store::set_connected(&mut tx, &workspace, Provider::Bamboohr, false, "priya")
            .await
            .unwrap();

        let commit_task = {
            let pool = pool.clone();
            let cfg = Arc::clone(&cfg);
            tokio::spawn(async move {
                run(
                    &pool,
                    &cfg,
                    &claim,
                    deadline(),
                    Trigger::Manual,
                    Some("priya"),
                )
                .await
            })
        };
        let run_waited = wait_for_hr_roster_lock(&pool, &commit_task, &workspace).await;
        tx.commit().await.unwrap();

        assert!(matches!(
            commit_task.await.unwrap(),
            Err(RunError::Disconnected)
        ));
        assert!(run_waited, "run commit did not wait on hr-roster lock");
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM bamboohr_runs WHERE workspace_id = $1",
                &workspace
            )
            .await,
            0
        );
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM hr_rosters WHERE workspace_id = $1 AND provider = 'bamboohr'",
                &workspace,
            )
            .await,
            0
        );
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM bamboohr_check_schedules
                 WHERE workspace_id = $1 AND lease_until IS NOT NULL",
                &workspace,
            )
            .await,
            0
        );
    }

    // Race B: disconnect + reconnect while claimed invalidates both claim_now and claim_due,
    // disconnected claim_due returns None without advancing next_due_at, and a post-reconnect run
    // recovers cleanly.
    {
        let workspace = access::random_token().unwrap();
        let cfg = Config::fixture(
            &workspace,
            SUBDOMAIN,
            fake.origin.clone(),
            FixtureCredentials::ApiKey(file),
        );
        let router = app(&pool, None).layer(Extension(Arc::clone(&cfg)));
        let cookie = sign_in(&pool, &router, &workspace, "priya", Role::Operator).await;

        assert_eq!(
            post(
                &router,
                "/api/connectors/inventory/bamboohr/disconnect",
                &cookie,
                json!({})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            post(
                &router,
                "/api/connectors/inventory/bamboohr/reconnect",
                &cookie,
                json!({})
            )
            .await
            .0,
            StatusCode::OK
        );

        let claim_b1 = {
            let mut tx = pool.begin().await.unwrap();
            let claim = claim_now(&mut tx, &workspace).await.unwrap().unwrap();
            tx.commit().await.unwrap();
            claim
        };
        assert_eq!(
            post(
                &router,
                "/api/connectors/inventory/bamboohr/disconnect",
                &cookie,
                json!({})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            post(
                &router,
                "/api/connectors/inventory/bamboohr/reconnect",
                &cookie,
                json!({})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert!(matches!(
            run(
                &pool,
                &cfg,
                &claim_b1,
                deadline(),
                Trigger::Manual,
                Some("priya")
            )
            .await,
            Err(RunError::Disconnected)
        ));
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM bamboohr_runs WHERE workspace_id = $1",
                &workspace
            )
            .await,
            0
        );
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM hr_rosters WHERE workspace_id = $1",
                &workspace
            )
            .await,
            0
        );

        // Scheduled claim_due fence + disconnected non-advancing claim_due.
        assert_eq!(
            post(
                &router,
                "/api/connectors/bamboohr/schedule",
                &cookie,
                json!({
                    "workspaceId": workspace,
                    "memberId": "priya",
                    "intervalHours": 1,
                    "enabled": true
                }),
            )
            .await
            .0,
            StatusCode::OK
        );
        sqlx::query(
            "UPDATE bamboohr_check_schedules
             SET next_due_at = now() - interval '1 minute'
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        let claim_b2 = claim_due(&pool, &workspace)
            .await
            .unwrap()
            .expect("due schedule must claim");
        assert_eq!(
            post(
                &router,
                "/api/connectors/inventory/bamboohr/disconnect",
                &cookie,
                json!({})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            post(
                &router,
                "/api/connectors/inventory/bamboohr/reconnect",
                &cookie,
                json!({})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert!(matches!(
            run(&pool, &cfg, &claim_b2, deadline(), Trigger::Scheduled, None).await,
            Err(RunError::Disconnected)
        ));
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM bamboohr_runs WHERE workspace_id = $1",
                &workspace
            )
            .await,
            0
        );

        assert_eq!(
            post(
                &router,
                "/api/connectors/inventory/bamboohr/disconnect",
                &cookie,
                json!({})
            )
            .await
            .0,
            StatusCode::OK
        );
        sqlx::query(
            "UPDATE bamboohr_check_schedules
             SET next_due_at = now() - interval '1 minute'
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        let due_before: Option<chrono::DateTime<Utc>> = sqlx::query_scalar(
            "SELECT next_due_at FROM bamboohr_check_schedules WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(claim_due(&pool, &workspace).await.unwrap().is_none());
        let due_after: Option<chrono::DateTime<Utc>> = sqlx::query_scalar(
            "SELECT next_due_at FROM bamboohr_check_schedules WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(due_after, due_before);

        assert_eq!(
            post(
                &router,
                "/api/connectors/inventory/bamboohr/reconnect",
                &cookie,
                json!({})
            )
            .await
            .0,
            StatusCode::OK
        );
        let fresh = claim_due(&pool, &workspace)
            .await
            .unwrap()
            .expect("reconnected schedule must claim");
        assert!(
            run(&pool, &cfg, &fresh, deadline(), Trigger::Scheduled, None)
                .await
                .is_ok()
        );
        let mut conn = pool.acquire().await.unwrap();
        let latest = hr_roster::latest(&mut conn, &workspace).await.unwrap();
        assert_eq!(
            latest
                .single()
                .map(|rec| (rec.provider, rec.roster.complete)),
            Some((Provider::Bamboohr, true))
        );
    }
}
