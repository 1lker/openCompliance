//! Deel router and database integration tests: full HTTP route contract, lease/disconnect
//! conflicts, role refusals, cross-workspace 404 byte-identical body isolation, 3-provider
//! `hr_roster::latest` fail-closed conflict handling, ghost-row disconnect from `/connectors`,
//! and Deel roster feeding downstream leaver and people-linking checks. No test ever calls Deel.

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
        Outcome as ContractOutcome, Provider, Target, google_directory, portable,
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
    Config, RunError, Trigger, claim_due, claim_now, deadline,
    routes::{configure_schedule, joiners_and_leavers, read, run_now},
    rules::{RULE, Receipt, TARGET_ID},
    run,
    test_support::{API_TOKEN, BEN, CLEO, FakeDeel, Page, envelope, token_file},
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
type Deel = Option<Arc<Config>>;

fn body<T: serde::Serialize>(value: T) -> Value {
    serde_json::to_value(value).unwrap()
}

async fn shown(state: &AppState, deel: &Deel, headers: &HeaderMap) -> Answer {
    serving(
        &state.access,
        Method::GET,
        "/connectors/deel",
        read(
            State(state.clone()),
            deel.clone().map(Extension),
            headers.clone(),
        ),
    )
    .await
    .map(|Json(connection)| (StatusCode::OK, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn listed(
    state: &AppState,
    deel: &Deel,
    headers: &HeaderMap,
    from: &str,
    to: &str,
) -> Answer {
    let period = serde_json::from_value(json!({ "from": from, "to": to })).unwrap();
    serving(
        &state.access,
        Method::GET,
        "/connectors/deel/joiners-and-leavers",
        joiners_and_leavers(
            State(state.clone()),
            deel.clone().map(Extension),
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
    deel: &Deel,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
) -> Answer {
    let request = serde_json::from_value(json!({ "workspaceId": workspace, "memberId": member }));
    serving(
        &state.access,
        Method::POST,
        "/connectors/deel/runs",
        run_now(
            State(state.clone()),
            deel.clone().map(Extension),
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
    deel: &Deel,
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
        "/connectors/deel/schedule",
        configure_schedule(
            State(state.clone()),
            deel.clone().map(Extension),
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
            "SELECT count(*) FROM deel_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM deel_check_schedules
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
    panic!("the Deel run did not record");
}

async fn disconnect_in_inventory(
    pool: &PgPool,
    workspace: &str,
    provider: Provider,
    resource: &str,
) {
    let mut tx = pool.begin().await.unwrap();
    open_compliance_connectors::connector_inventory::store::lock(
        &mut tx,
        workspace,
        provider,
        &[resource.to_owned()],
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
async fn deel_routes_run_schedule_joiners_leavers_and_replay_offline() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let fake = FakeDeel::start().await;
    let (_dir, file) = token_file();
    let deel = Some(Config::fixture(&workspace, fake.origin.clone(), file));

    // Before first run: configured, no latestRun/roster, 404 on period.
    let (_, before) = shown(&state, &deel, &operator).await.unwrap();
    assert_eq!(before["configured"], true);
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
        listed(&state, &deel, &operator, "2026-01-01", "2026-03-31")
            .await
            .unwrap_err()
            .0,
        StatusCode::NOT_FOUND
    );

    // Start manual run -> 202 Accepted.
    let (status, running) = started(&state, &deel, &operator, &workspace, "priya")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(running["running"], true);
    recorded_run(&pool, &workspace, 1).await;

    // Read connection after run: passed, verified, people:read & worker:read granted, preset-only scopes null.
    let (_, connection) = shown(&state, &deel, &operator).await.unwrap();
    let run = &connection["latestRun"];
    assert_eq!(run["outcome"], "passed");
    assert_eq!(run["trigger"], "manual");
    assert_eq!(run["failure"], Value::Null);
    assert_eq!(connection["health"], "verified");
    assert_eq!(connection["roster"]["complete"], true);
    assert_eq!(connection["roster"]["people"].as_array().unwrap().len(), 4);
    let scopes = connection["scopes"].as_array().unwrap();
    assert_eq!(scopes.len(), 4);
    assert_eq!(scopes[0]["scope"], "people:read");
    assert_eq!(scopes[0]["granted"], true);
    assert_eq!(scopes[1]["scope"], "worker:read");
    assert_eq!(scopes[1]["granted"], true);
    assert!(scopes[2..].iter().all(|s| s["granted"].is_null()));

    // Verify stored receipt replays offline (Receipt::replay + rules::roster).
    let stored: Value = sqlx::query_scalar("SELECT receipt FROM deel_runs WHERE workspace_id = $1")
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
             WHERE workspace_id = $1 AND rule_id = 'deel.roster-complete'",
            &workspace,
        )
        .await,
        1
    );
    assert_eq!(RULE.id, "deel.roster-complete");

    // Joiners and leavers: 200 on valid range, 400 on inverted range.
    let (_, period) = listed(&state, &deel, &operator, "2026-01-01", "2026-03-31")
        .await
        .unwrap();
    assert_eq!(period["joiners"].as_array().unwrap().len(), 1);
    assert_eq!(period["joiners"][0]["id"], BEN);
    assert_eq!(period["leavers"].as_array().unwrap().len(), 1);
    assert_eq!(period["leavers"][0]["id"], CLEO);
    assert_eq!(
        listed(&state, &deel, &operator, "2026-03-31", "2026-01-01")
            .await
            .unwrap_err()
            .0,
        StatusCode::BAD_REQUEST
    );

    // Schedule: invalid interval -> 400; valid interval -> 200 and records Activity event.
    assert_eq!(
        scheduled(&state, &deel, &operator, &workspace, "priya", 0, true)
            .await
            .unwrap_err()
            .0,
        StatusCode::BAD_REQUEST
    );
    let (_, saved) = scheduled(&state, &deel, &operator, &workspace, "priya", 24, true)
        .await
        .unwrap();
    assert_eq!(saved["schedule"]["intervalHours"], 24);
    assert_eq!(saved["schedule"]["enabled"], true);
    assert!(saved["nextRunAt"].is_string());

    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM access_events WHERE workspace_id = $1
               AND kind IN ('deel_collected', 'deel_schedule_configured')",
            &workspace,
        )
        .await,
        2
    );

    // Confirm zero API token or personal PII leakage anywhere.
    for text in [
        connection.to_string(),
        stored.to_string(),
        saved.to_string(),
        String::from_utf8_lossy(&exported_bytes).into_owned(),
    ] {
        assert!(!text.contains(API_TOKEN));
        assert!(!text.contains("personal-never-store@example.com"));
        assert!(!text.contains("999-88-7777"));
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
    let fake = FakeDeel::start().await;
    fake.clear();
    fake.set(0, vec![Page::ok(envelope(Vec::new(), 0, 0, 100))]);
    let (_dir, file) = token_file();
    let deel = Some(Config::fixture(&workspace, fake.origin.clone(), file));

    // Empty listing records InsufficientEvidence + roster_complete = false -> joiners-and-leavers 409.
    started(&state, &deel, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 1).await;
    let (_, conn) = shown(&state, &deel, &operator).await.unwrap();
    assert_eq!(conn["latestRun"]["outcome"], "insufficient_evidence");
    assert_eq!(conn["roster"]["complete"], false);
    let (status, err) = listed(&state, &deel, &operator, "2026-01-01", "2026-12-31")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "roster_incomplete");

    // Active lease -> POST /runs returns 409 deel_run_in_progress.
    {
        let mut conn = pool.acquire().await.unwrap();
        let claim = claim_now(&mut conn, &workspace).await.unwrap();
        assert!(claim.is_some());
    }
    let (status, err) = started(&state, &deel, &operator, &workspace, "priya")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "deel_run_in_progress");

    // Clear lease, disconnect in connector_inventory -> 409 connector_disconnected on run & enable schedule.
    sqlx::query("UPDATE deel_check_schedules SET lease_until = NULL WHERE workspace_id = $1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    disconnect_in_inventory(&pool, &workspace, Provider::Deel, TARGET_ID).await;

    let (status, err) = started(&state, &deel, &operator, &workspace, "priya")
        .await
        .unwrap_err();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(err["error"], "connector_disconnected");

    let (status, err) = scheduled(&state, &deel, &operator, &workspace, "priya", 12, true)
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
    let fake = FakeDeel::start().await;
    let (_dir, file) = token_file();
    let deel = Config::fixture(&owner, fake.origin.clone(), file);

    // Non-operator roles get 403 role_not_allowed on all 4 routes.
    let deel_opt = Some(deel.clone());
    for (member, role) in [
        ("rahul", Role::Reviewer),
        ("tomas", Role::Tester),
        ("ines", Role::Participant),
    ] {
        let headers = session(&pool, &owner, member, role).await;
        for answer in [
            shown(&state, &deel_opt, &headers).await,
            listed(&state, &deel_opt, &headers, "2026-01-01", "2026-03-31").await,
            started(&state, &deel_opt, &headers, &owner, member).await,
            scheduled(&state, &deel_opt, &headers, &owner, member, 24, true).await,
        ] {
            let (status, err) = answer.unwrap_err();
            assert_eq!(status, StatusCode::FORBIDDEN);
            assert_eq!(err["error"], "role_not_allowed");
        }
    }

    // Cross-workspace 404 byte-identical body check through the real router.
    let router_with = app(&pool, None).layer(Extension(deel));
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
            "/api/connectors/deel/joiners-and-leavers?from=2026-01-01&to=2026-03-31",
            None,
        ),
        (
            Method::POST,
            "/api/connectors/deel/runs",
            Some(json!({ "workspaceId": other, "memberId": "alex" })),
        ),
        (
            Method::POST,
            "/api/connectors/deel/schedule",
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
async fn three_provider_hr_roster_composes_disconnects_and_feeds_downstream_leaver_check() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;

    // 1. Seed older Rippling (T-3h) and BambooHR (T-1h) rosters side-by-side in hr_rosters.
    let now = Utc::now();
    let rippling_roster = Roster {
        as_of: now - Duration::hours(3),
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
    let bamboohr_roster = Roster {
        as_of: now - Duration::hours(1),
        complete: true,
        people: vec![Person {
            id: "bhr-101".to_owned(),
            status: Status::Leaver,
            source_status: "Inactive".to_owned(),
            start_date: Some(NaiveDate::from_ymd_opt(2023, 6, 1).unwrap()),
            end_date: Some(NaiveDate::from_ymd_opt(2026, 2, 10).unwrap()),
            work_email: Some("bamboohr-leaver@northwind.example".to_owned()),
            manager_id: None,
            department: Some("Finance".to_owned()),
            title: Some("Controller".to_owned()),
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
        hr_roster::record(&mut conn, &workspace, Provider::Bamboohr, &bamboohr_roster)
            .await
            .unwrap();
    }

    // 2. Run Deel connector -> records the Deel roster alongside active Rippling + BambooHR rows.
    let fake = FakeDeel::start().await;
    let (_dir, file) = token_file();
    let deel_cfg = Config::fixture(&workspace, fake.origin.clone(), file);
    let deel = Some(Arc::clone(&deel_cfg));
    started(&state, &deel, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 1).await;

    // 3. Three non-disconnected HR providers -> hr_roster::latest composes all three into one roster.
    let composed_three = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    let rec_three = composed_three
        .single()
        .expect("three active HR providers compose into one roster");
    assert_eq!(
        rec_three.providers(),
        vec![Provider::Bamboohr, Provider::Deel, Provider::Rippling]
    );
    assert_eq!(rec_three.source_label(), "BambooHR, Deel, and Rippling");
    assert_eq!(rec_three.roster.as_of, rippling_roster.as_of);
    assert!(rec_three.roster.complete);

    // 4. Both leaver checks (Google Workspace) and people-linking checks (GitHub) evaluate the
    //    3-source composed roster cleanly.
    let check_now = Utc::now();
    let run = google_directory::Run {
        workspace: &workspace,
        customer: "C01northwind",
        granted: &[READ_SCOPE.to_owned()],
        started_at: check_now - Duration::seconds(5),
        finished_at: check_now,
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
    let google_three =
        google_directory::leavers_result(&run, &failing_reading, &composed_three, &settings);
    assert_eq!(google_three.outcome(), ContractOutcome::Failed);
    let google_three_json = serde_json::to_string(&google_three).unwrap();
    assert!(google_three_json.contains("BambooHR, Deel, and Rippling"));
    assert!(google_three_json.contains("cleo@northwind.example"));
    assert!(google_three_json.contains("bamboohr-leaver@northwind.example"));
    assert!(google_three_json.contains("rippling-leaver@northwind.example"));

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
    let gh_three = github_linked_people::result(
        &workspace,
        Target {
            id: "1".to_owned(),
            name: "northwind".to_owned(),
        },
        &gh_accounts,
        &composed_three,
        &gh_settings,
        check_now - Duration::seconds(5),
        check_now,
    );
    assert_eq!(gh_three.outcome(), ContractOutcome::Passed);

    // 5. Disconnect Rippling -> 2 active providers remain (BambooHR and Deel) -> composed cleanly.
    disconnect_in_inventory(&pool, &workspace, Provider::Rippling, "company").await;
    let composed_two = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    let rec_two = composed_two
        .single()
        .expect("two active HR providers compose into one roster");
    assert_eq!(
        rec_two.providers(),
        vec![Provider::Bamboohr, Provider::Deel]
    );
    assert_eq!(rec_two.roster.as_of, bamboohr_roster.as_of);
    let google_two =
        google_directory::leavers_result(&run, &failing_reading, &composed_two, &settings);
    assert_eq!(google_two.outcome(), ContractOutcome::Failed);
    let google_two_json = serde_json::to_string(&google_two).unwrap();
    assert!(google_two_json.contains("BambooHR and Deel"));
    assert!(!google_two_json.contains("rippling-leaver@northwind.example"));

    // 6. Disconnect unconfigured ghost BambooHR via real HTTP connector inventory routes.
    let router = app(&pool, None).layer(Extension(deel_cfg));
    let cookie = sign_in(&pool, &router, &workspace, "priya", Role::Operator).await;
    let disconnect_bhr = router
        .clone()
        .oneshot(
            Request::post("/api/connectors/inventory/bamboohr/disconnect")
                .header(header::COOKIE, &cookie)
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disconnect_bhr.status(), StatusCode::OK);
    let disconnect_bhr_body: Value = serde_json::from_slice(
        &to_bytes(disconnect_bhr.into_body(), usize::MAX)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(disconnect_bhr_body["connector"]["provider"], "bamboohr");
    assert_eq!(
        disconnect_bhr_body["connector"]["collection"],
        "not_configured"
    );
    assert!(disconnect_bhr_body["connector"]["disconnected"]["at"].is_string());

    let reconnect_bhr = router
        .clone()
        .oneshot(
            Request::post("/api/connectors/inventory/bamboohr/reconnect")
                .header(header::COOKIE, &cookie)
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reconnect_bhr.status(), StatusCode::NOT_FOUND);

    // 7. Now only Deel is active -> hr_roster::latest returns Latest::One(Deel), and both leaver
    //    and people-linking checks succeed using Deel's roster.
    let latest_deel = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    let recorded_deel = latest_deel
        .single()
        .expect("single active Deel roster after disconnecting Rippling and BambooHR");
    assert_eq!(recorded_deel.provider, Provider::Deel);
    assert!(recorded_deel.roster.complete);
    assert!(
        recorded_deel
            .roster
            .people
            .iter()
            .any(|p| p.id == CLEO && p.status == Status::Leaver)
    );

    let failed_check =
        google_directory::leavers_result(&run, &failing_reading, &latest_deel, &settings);
    assert_eq!(failed_check.outcome(), ContractOutcome::Failed);
    let failed_text = serde_json::to_string(&failed_check).unwrap();
    assert!(failed_text.contains("Deel"));
    assert!(failed_text.contains("cleo@northwind.example"));

    let mut suspended_cleo = active_cleo_user;
    suspended_cleo.suspended = true;
    let passing_reading = Reading {
        users: Ok(vec![suspended_cleo]),
        policies: Ok(Vec::new()),
    };
    let passed_check =
        google_directory::leavers_result(&run, &passing_reading, &latest_deel, &settings);
    assert_eq!(passed_check.outcome(), ContractOutcome::Passed);

    let gh_passed = github_linked_people::result(
        &workspace,
        Target {
            id: "1".to_owned(),
            name: "northwind".to_owned(),
        },
        &gh_accounts,
        &latest_deel,
        &gh_settings,
        check_now - Duration::seconds(5),
        check_now,
    );
    assert_eq!(gh_passed.outcome(), ContractOutcome::Passed);
    assert!(serde_json::to_string(&gh_passed).unwrap().contains("Deel"));

    // 8. Reconnecting BambooHR in DB after step 6's HTTP disconnect (which advanced BambooHR's
    //    connection_generation fence without deleting its hr_rosters row) does NOT resurrect the
    //    pre-disconnect roster: hr_roster::latest fails closed naming BambooHR as incomplete until
    //    a fresh BambooHR roster is recorded.
    reconnect_in_inventory(&pool, &workspace, Provider::Bamboohr).await;
    let reconnected_without_run = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    let rec_incomplete = reconnected_without_run
        .single()
        .expect("reconnected BambooHR alongside Deel must fail closed");
    assert_eq!(
        rec_incomplete.providers(),
        vec![Provider::Bamboohr, Provider::Deel]
    );
    assert!(!rec_incomplete.roster.complete);
    assert_eq!(
        rec_incomplete.incomplete_providers(),
        vec![Provider::Bamboohr]
    );
    assert!(rec_incomplete.roster.people.is_empty());

    // 9. Recording a fresh BambooHR roster restores complete multi-HR composition, and then
    //    disconnecting Deel leaves only BambooHR active -> single-source Latest::One(BambooHR).
    {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::record(&mut conn, &workspace, Provider::Bamboohr, &bamboohr_roster)
            .await
            .unwrap();
    }
    let composed_again = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    let rec_complete = composed_again
        .single()
        .expect("fresh BambooHR roster alongside Deel composes cleanly");
    assert_eq!(
        rec_complete.providers(),
        vec![Provider::Bamboohr, Provider::Deel]
    );
    assert!(rec_complete.roster.complete);

    disconnect_in_inventory(&pool, &workspace, Provider::Deel, TARGET_ID).await;
    let only_bamboohr = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    let only_bhr = only_bamboohr
        .single()
        .expect("single active BambooHR roster");
    assert_eq!(only_bhr.provider, Provider::Bamboohr);
    assert!(only_bhr.roster.sources.is_empty());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn disconnect_and_reconnect_deel_via_http_fails_closed_until_fresh_run_completes() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;

    let now = Utc::now();
    let bamboohr_roster = Roster {
        as_of: now - Duration::hours(1),
        complete: true,
        people: vec![Person {
            id: "bhr-101".to_owned(),
            status: Status::Leaver,
            source_status: "Inactive".to_owned(),
            start_date: Some(NaiveDate::from_ymd_opt(2023, 6, 1).unwrap()),
            end_date: Some(NaiveDate::from_ymd_opt(2026, 2, 10).unwrap()),
            work_email: Some("bamboohr-leaver@northwind.example".to_owned()),
            manager_id: None,
            department: Some("Finance".to_owned()),
            title: Some("Controller".to_owned()),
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
        hr_roster::record(&mut conn, &workspace, Provider::Bamboohr, &bamboohr_roster)
            .await
            .unwrap();
    }

    let fake = FakeDeel::start().await;
    let (_dir, file) = token_file();
    let deel_cfg = Config::fixture(&workspace, fake.origin.clone(), file);
    let deel = Some(Arc::clone(&deel_cfg));
    started(&state, &deel, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 1).await;

    let before = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    let before_rec = before.single().expect("composed BambooHR + Deel roster");
    assert!(before_rec.roster.complete);
    assert_eq!(
        before_rec.providers(),
        vec![Provider::Bamboohr, Provider::Deel]
    );

    let router = app(&pool, None).layer(Extension(deel_cfg));
    let cookie = sign_in(&pool, &router, &workspace, "priya", Role::Operator).await;

    // Disconnect Deel through the real HTTP route -> advances Deel's connection_generation fence
    // without deleting its hr_rosters row.
    let disconnect_res = router
        .clone()
        .oneshot(
            Request::post("/api/connectors/inventory/deel/disconnect")
                .header(header::COOKIE, &cookie)
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(disconnect_res.status(), StatusCode::OK);

    let after_disconnect = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    let after_disconnect_rec = after_disconnect
        .single()
        .expect("single active BambooHR roster after disconnecting Deel");
    assert_eq!(after_disconnect_rec.provider, Provider::Bamboohr);
    assert!(after_disconnect_rec.roster.complete);
    assert!(after_disconnect_rec.roster.sources.is_empty());

    // Reconnect Deel through HTTP without running it -> must fail closed naming Deel as
    // incomplete rather than resurrecting the stale pre-disconnect Deel roster.
    let reconnect_res = router
        .clone()
        .oneshot(
            Request::post("/api/connectors/inventory/deel/reconnect")
                .header(header::COOKIE, &cookie)
                .header(header::ORIGIN, ROUTER_ORIGIN)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reconnect_res.status(), StatusCode::OK);

    let after_reconnect = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    let after_reconnect_rec = after_reconnect
        .single()
        .expect("reconnected Deel alongside BambooHR must fail closed");
    assert!(!after_reconnect_rec.roster.complete);
    assert_eq!(
        after_reconnect_rec.providers(),
        vec![Provider::Bamboohr, Provider::Deel]
    );
    assert_eq!(
        after_reconnect_rec.incomplete_providers(),
        vec![Provider::Deel]
    );
    assert!(after_reconnect_rec.roster.people.is_empty());

    // Once a fresh Deel collection run finishes, multi-HR composition becomes complete again.
    started(&state, &deel, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 2).await;

    let after_fresh_run = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    let after_fresh_rec = after_fresh_run
        .single()
        .expect("composed BambooHR + Deel roster after fresh Deel run");
    assert!(after_fresh_rec.roster.complete);
    assert_eq!(
        after_fresh_rec.providers(),
        vec![Provider::Bamboohr, Provider::Deel]
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn legal_hold_on_hr_roster_survives_deel_disconnect_and_reconnect_stays_fenced_until_fresh_run()
 {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;

    let fake = FakeDeel::start().await;
    let (_dir, file) = token_file();
    let deel_cfg = Config::fixture(&workspace, fake.origin.clone(), file);
    let deel = Some(Arc::clone(&deel_cfg));
    started(&state, &deel, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 1).await;

    let router = app(&pool, None).layer(Extension(deel_cfg));
    let cookie = sign_in(&pool, &router, &workspace, "priya", Role::Operator).await;

    // Place a legal hold on `people_records / hr_roster:deel`.
    let (hold_status, hold_body) = post(
        &router,
        "/api/retention/legal-holds",
        &cookie,
        json!({
            "workspaceId": workspace,
            "memberId": "priya",
            "requestId": "hold-deel-hr-roster-1",
            "evidenceClass": "people_records",
            "recordId": "hr_roster:deel",
            "title": "Litigation Hold 2026-DEEL",
            "reason": "Preserve Deel people roster record across disconnect"
        }),
    )
    .await;
    assert_eq!(hold_status, StatusCode::CREATED, "{hold_body}");

    let (before_status, before_rec_status) = get(
        &router,
        "/api/retention/records/people_records/hr_roster:deel/status",
        &cookie,
    )
    .await;
    assert_eq!(before_status, StatusCode::OK, "{before_rec_status}");
    assert!(
        before_rec_status["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["kind"] == "legal_hold"),
        "{before_rec_status}"
    );

    // Disconnect Deel -> held hr_roster:deel row stays readable (200 OK) with its legal hold intact,
    // while hr_roster::latest returns Latest::None.
    let (disc_status, disc_body) = post(
        &router,
        "/api/connectors/inventory/deel/disconnect",
        &cookie,
        json!({}),
    )
    .await;
    assert_eq!(disc_status, StatusCode::OK, "{disc_body}");

    let (after_disc_status, after_disc_rec) = get(
        &router,
        "/api/retention/records/people_records/hr_roster:deel/status",
        &cookie,
    )
    .await;
    assert_eq!(
        after_disc_status,
        StatusCode::OK,
        "held hr_roster:deel must not be deleted on disconnect: {after_disc_rec}"
    );
    assert!(
        after_disc_rec["blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b["kind"] == "legal_hold"),
        "{after_disc_rec}"
    );
    {
        let mut conn = pool.acquire().await.unwrap();
        assert_eq!(
            hr_roster::latest(&mut conn, &workspace).await.unwrap(),
            Latest::None
        );
    }

    // Reconnect Deel without a fresh run -> stays fenced out (Latest::None), never resurrecting
    // the pre-disconnect row while the held row remains inspectable.
    let (reconn_status, reconn_body) = post(
        &router,
        "/api/connectors/inventory/deel/reconnect",
        &cookie,
        json!({}),
    )
    .await;
    assert_eq!(reconn_status, StatusCode::OK, "{reconn_body}");
    {
        let mut conn = pool.acquire().await.unwrap();
        assert_eq!(
            hr_roster::latest(&mut conn, &workspace).await.unwrap(),
            Latest::None
        );
    }
    let (after_reconn_status, _) = get(
        &router,
        "/api/retention/records/people_records/hr_roster:deel/status",
        &cookie,
    )
    .await;
    assert_eq!(after_reconn_status, StatusCode::OK);

    // Fresh post-reconnect Deel run restores active hr_roster::latest visibility.
    started(&state, &deel, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 2).await;
    let restored = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    let rec = restored
        .single()
        .expect("fresh post-reconnect Deel run restores active roster");
    assert_eq!(rec.provider, Provider::Deel);
    assert!(rec.roster.complete);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn unconfigured_reconnected_hr_provider_without_fresh_run_is_visible_and_disconnectable() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;

    let bamboohr_roster = Roster {
        as_of: Utc::now() - Duration::hours(1),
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
        hr_roster::record(&mut conn, &workspace, Provider::Bamboohr, &bamboohr_roster)
            .await
            .unwrap();
    }

    let fake = FakeDeel::start().await;
    let (_dir, file) = token_file();
    let deel_cfg = Config::fixture(&workspace, fake.origin.clone(), file);
    let deel = Some(Arc::clone(&deel_cfg));
    started(&state, &deel, &operator, &workspace, "priya")
        .await
        .unwrap();
    recorded_run(&pool, &workspace, 1).await;

    // Disconnect and reconnect Deel while configured, without running a fresh Deel collection.
    let router_with_deel = app(&pool, None).layer(Extension(deel_cfg));
    let cookie = sign_in(
        &pool,
        &router_with_deel,
        &workspace,
        "priya",
        Role::Operator,
    )
    .await;
    assert_eq!(
        post(
            &router_with_deel,
            "/api/connectors/inventory/deel/disconnect",
            &cookie,
            json!({}),
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        post(
            &router_with_deel,
            "/api/connectors/inventory/deel/reconnect",
            &cookie,
            json!({}),
        )
        .await
        .0,
        StatusCode::OK
    );

    // Confirm hr_roster::latest now fails closed naming Deel as incomplete.
    {
        let mut conn = pool.acquire().await.unwrap();
        let partial = hr_roster::latest(&mut conn, &workspace).await.unwrap();
        let rec = partial.single().unwrap();
        assert!(!rec.roster.complete);
        assert_eq!(rec.incomplete_providers(), vec![Provider::Deel]);
    }

    // Mount a router WITHOUT Deel configured: GET /api/connectors/inventory must still list Deel,
    // POST /disconnect must answer 200 (collection == not_configured), and hr_roster::latest must
    // recover to complete BambooHR-only.
    let router_without_deel = app(&pool, None);
    let (inv_status, inv_body) =
        get(&router_without_deel, "/api/connectors/inventory", &cookie).await;
    assert_eq!(inv_status, StatusCode::OK, "{inv_body}");
    let deel_row = inv_body["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "deel")
        .expect("reconnected unconfigured Deel must stay visible on /connectors");
    assert_eq!(deel_row["collection"], "connected");

    let (disc_status, disc_body) = post(
        &router_without_deel,
        "/api/connectors/inventory/deel/disconnect",
        &cookie,
        json!({}),
    )
    .await;
    assert_eq!(disc_status, StatusCode::OK, "{disc_body}");
    assert_eq!(disc_body["connector"]["provider"], "deel");
    assert_eq!(disc_body["connector"]["collection"], "not_configured");
    assert!(disc_body["connector"]["disconnected"]["at"].is_string());

    let (inv_after_status, inv_after_body) =
        get(&router_without_deel, "/api/connectors/inventory", &cookie).await;
    assert_eq!(inv_after_status, StatusCode::OK);
    assert!(
        !inv_after_body["connectors"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["provider"] == "deel")
    );

    let recovered = {
        let mut conn = pool.acquire().await.unwrap();
        hr_roster::latest(&mut conn, &workspace).await.unwrap()
    };
    let rec = recovered
        .single()
        .expect("BambooHR-only roster after disconnecting unconfigured Deel");
    assert_eq!(rec.provider, Provider::Bamboohr);
    assert!(rec.roster.complete);
    assert!(rec.roster.sources.is_empty());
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
            .bind(Provider::Deel.as_str())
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
async fn deel_in_flight_run_serializes_first_disconnect_and_fences_disconnect_reconnect() {
    let pool = pool().await;
    let fake = FakeDeel::start().await;
    let (_dir, file) = token_file();

    // Race A1: first-ever disconnect vs in-flight run commit paused on lock_claim.
    {
        let workspace = access::random_token().unwrap();
        let cfg = Config::fixture(&workspace, fake.origin.clone(), file.clone());
        let router = app(&pool, None).layer(Extension(Arc::clone(&cfg)));
        let cookie = sign_in(&pool, &router, &workspace, "priya", Role::Operator).await;

        let claim = {
            let mut tx = pool.begin().await.unwrap();
            let claim = claim_now(&mut tx, &workspace).await.unwrap().unwrap();
            tx.commit().await.unwrap();
            claim
        };
        let mut hold = pool.begin().await.unwrap();
        let hold_pid: i32 = sqlx::query_scalar(
            "SELECT pg_backend_pid() FROM deel_check_schedules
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
                    "/api/connectors/inventory/deel/disconnect",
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

        let mut conn = pool.acquire().await.unwrap();
        assert_eq!(
            hr_roster::latest(&mut conn, &workspace).await.unwrap(),
            Latest::None
        );
        assert_eq!(
            post(
                &router,
                "/api/connectors/inventory/deel/reconnect",
                &cookie,
                json!({})
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            hr_roster::latest(&mut conn, &workspace).await.unwrap(),
            Latest::None
        );
    }

    // Race A2: uncommitted first-ever disconnect enters first vs concurrent run commit.
    {
        let workspace = access::random_token().unwrap();
        let cfg = Config::fixture(&workspace, fake.origin.clone(), file.clone());
        let router = app(&pool, None).layer(Extension(Arc::clone(&cfg)));
        let _cookie = sign_in(&pool, &router, &workspace, "priya", Role::Operator).await;

        let claim = {
            let mut tx = pool.begin().await.unwrap();
            let claim = claim_now(&mut tx, &workspace).await.unwrap().unwrap();
            tx.commit().await.unwrap();
            claim
        };
        let mut tx = pool.begin().await.unwrap();
        hr_roster::lock(&mut tx, &workspace, Provider::Deel)
            .await
            .unwrap();
        inventory_store::lock(
            &mut tx,
            &workspace,
            Provider::Deel,
            &[TARGET_ID.to_owned()],
            "priya",
        )
        .await
        .unwrap();
        inventory_store::set_connected(&mut tx, &workspace, Provider::Deel, false, "priya")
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
                "SELECT count(*) FROM deel_runs WHERE workspace_id = $1",
                &workspace
            )
            .await,
            0
        );
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM hr_rosters WHERE workspace_id = $1 AND provider = 'deel'",
                &workspace,
            )
            .await,
            0
        );
        assert_eq!(
            count(
                &pool,
                "SELECT count(*) FROM deel_check_schedules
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
        let cfg = Config::fixture(&workspace, fake.origin.clone(), file);
        let router = app(&pool, None).layer(Extension(Arc::clone(&cfg)));
        let cookie = sign_in(&pool, &router, &workspace, "priya", Role::Operator).await;

        assert_eq!(
            post(
                &router,
                "/api/connectors/inventory/deel/disconnect",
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
                "/api/connectors/inventory/deel/reconnect",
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
                "/api/connectors/inventory/deel/disconnect",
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
                "/api/connectors/inventory/deel/reconnect",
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
                "SELECT count(*) FROM deel_runs WHERE workspace_id = $1",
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

        assert_eq!(
            post(
                &router,
                "/api/connectors/deel/schedule",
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
            "UPDATE deel_check_schedules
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
                "/api/connectors/inventory/deel/disconnect",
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
                "/api/connectors/inventory/deel/reconnect",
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
                "SELECT count(*) FROM deel_runs WHERE workspace_id = $1",
                &workspace
            )
            .await,
            0
        );

        assert_eq!(
            post(
                &router,
                "/api/connectors/inventory/deel/disconnect",
                &cookie,
                json!({})
            )
            .await
            .0,
            StatusCode::OK
        );
        sqlx::query(
            "UPDATE deel_check_schedules
             SET next_due_at = now() - interval '1 minute'
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        let due_before: Option<chrono::DateTime<Utc>> = sqlx::query_scalar(
            "SELECT next_due_at FROM deel_check_schedules WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(claim_due(&pool, &workspace).await.unwrap().is_none());
        let due_after: Option<chrono::DateTime<Utc>> = sqlx::query_scalar(
            "SELECT next_due_at FROM deel_check_schedules WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(due_after, due_before);

        assert_eq!(
            post(
                &router,
                "/api/connectors/inventory/deel/reconnect",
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
            Some((Provider::Deel, true))
        );
    }
}
