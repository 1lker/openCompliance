//! Kandji (Iru) API routes against a scratch PostgreSQL database and a synthetic Kandji server.
//! Covers full flow (collect, schedule, offline replay), permission and workspace boundaries
//! (403 for reviewer/contributor, byte-identical 404 cross-workspace), disconnect stopping
//! collection, unset-setting completeness and `rule_scope_decided`, claim fence and pause gate,
//! shared `device_rosters` feeding CrowdStrike Falcon sensor coverage, and zero secret leakage.

use std::sync::Arc;

use axum::{
    Extension, Json,
    extract::State,
    http::{HeaderMap, Method, StatusCode, header},
};
use chrono::{Duration, Utc};
use open_compliance_connectors::{
    connector_contract::Provider,
    device_roster::{self, Platform},
    test_settings::{self, Change as SettingChange, Value as SettingValue},
};
use serde_json::{Value, json};
use sqlx::PgPool;

use super::{
    Config, RunError, Trigger, claim_due, claim_now, deadline, observe,
    routes::{configure_schedule, read, run_now},
    rule_scope_decided,
    rules::{
        EXCLUDED_BLUEPRINT_IDS, FILEVAULT_RULE, FileVaultParameters, MAX_DAYS_SINCE_LAST_CHECKIN,
        Receipt,
    },
    run, store_run,
    test_support::{
        API_TOKEN, APPLE_TV, FakeKandji, MAC_ENCRYPTED, MAC_UNMANAGED, Page, RECOVERY_KEY_SENTINEL,
        STANDARD_BLUEPRINT_ID, WIN_LAPTOP, device_json, filevault_json, filevault_parameters,
        filevault_settings_from, prism_page, token_file,
    },
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    route_guard_app::serving,
    test_catalog::tests::{app, get, post, sign_in},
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
type KandjiConfig = Option<Arc<Config>>;

fn body<T: serde::Serialize>(value: T) -> Value {
    serde_json::to_value(value).unwrap()
}

async fn shown(state: &AppState, kandji: &KandjiConfig, headers: &HeaderMap) -> Answer {
    serving(
        &state.access,
        Method::GET,
        "/connectors/kandji",
        read(
            State(state.clone()),
            kandji.clone().map(Extension),
            headers.clone(),
        ),
    )
    .await
    .map(|Json(connection)| (StatusCode::OK, body(connection)))
    .map_err(|err| (err.status(), json!({ "error": err.code() })))
}

async fn started(
    state: &AppState,
    kandji: &KandjiConfig,
    headers: &HeaderMap,
    workspace: &str,
    member: &str,
) -> Answer {
    let request = serde_json::from_value(json!({ "workspaceId": workspace, "memberId": member }));
    serving(
        &state.access,
        Method::POST,
        "/connectors/kandji/runs",
        run_now(
            State(state.clone()),
            kandji.clone().map(Extension),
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
    kandji: &KandjiConfig,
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
        "/connectors/kandji/schedule",
        configure_schedule(
            State(state.clone()),
            kandji.clone().map(Extension),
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
            "SELECT count(*) FROM kandji_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
            && count(
                pool,
                "SELECT count(*) FROM kandji_check_schedules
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
    panic!("the Kandji (Iru) run did not record");
}

async fn recorded_falcon_runs(pool: &PgPool, workspace: &str, runs: i64) {
    for _ in 0..1000 {
        if count(
            pool,
            "SELECT count(*) FROM crowdstrike_falcon_runs WHERE workspace_id = $1",
            workspace,
        )
        .await
            >= runs
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the CrowdStrike Falcon run did not record");
}

async fn seed_settings(pool: &PgPool, workspace: &str, member: &str, params: &FileVaultParameters) {
    let mut tx = pool.begin().await.unwrap();
    let bp_change = if params.excluded_blueprint_ids.is_empty() {
        SettingChange::None
    } else {
        SettingChange::Operator {
            value: SettingValue::Names {
                names: params.excluded_blueprint_ids.clone(),
            },
        }
    };
    test_settings::change(
        &mut tx,
        workspace,
        FILEVAULT_RULE.id,
        &EXCLUDED_BLUEPRINT_IDS,
        bp_change,
        member,
    )
    .await
    .unwrap()
    .unwrap();
    if let Some(days) = params.max_days_since_last_checkin {
        test_settings::change(
            &mut tx,
            workspace,
            FILEVAULT_RULE.id,
            &MAX_DAYS_SINCE_LAST_CHECKIN,
            SettingChange::Operator {
                value: SettingValue::Days {
                    days: u16::try_from(days).unwrap(),
                },
            },
            member,
        )
        .await
        .unwrap()
        .unwrap();
    }
    tx.commit().await.unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn kandji_routes_enforce_boundaries_schedule_run_replay_and_zero_secret_leaks() {
    let pool = pool().await;
    let state = app_state(&pool);
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let operator = session(&pool, &workspace, "priya", Role::Operator).await;
    let reviewer = session(&pool, &workspace, "alex", Role::Reviewer).await;
    let other_operator = session(&pool, &other_workspace, "sam", Role::Operator).await;

    let fake = FakeKandji::start().await;
    fake.all_passing();
    let (_dir, path) = token_file();
    let kandji = Some(Config::with_origin_for_test(
        &workspace,
        fake.origin.clone(),
        path,
    ));

    // Unconfigured workspace and cross-workspace config answer byte-identical 404 on writes.
    let unconfigured_run = started(&state, &None, &operator, &workspace, "priya")
        .await
        .unwrap_err();
    let other_run = started(&state, &kandji, &other_operator, &other_workspace, "sam")
        .await
        .unwrap_err();
    assert_eq!(unconfigured_run.0, StatusCode::NOT_FOUND);
    assert_eq!(unconfigured_run, other_run);

    let (_, other_read) = shown(&state, &kandji, &other_operator).await.unwrap();
    assert_eq!(other_read["configured"], false);

    // Non-operator gets 403 on GET / POST.
    let (reviewer_status, _) = shown(&state, &kandji, &reviewer).await.unwrap_err();
    assert_eq!(reviewer_status, StatusCode::FORBIDDEN);

    // Unset max_days_since_last_checkin: run completes with complete = true, insufficient_evidence,
    // and rule_scope_decided == false.
    let (status, _) = started(&state, &kandji, &operator, &workspace, "priya")
        .await
        .unwrap();
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 1).await;

    let complete: bool = sqlx::query_scalar(
        "SELECT complete FROM kandji_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(complete);

    {
        let mut conn = pool.acquire().await.unwrap();
        assert!(
            !rule_scope_decided(
                &mut conn,
                &workspace,
                kandji.as_ref().unwrap().api_host(),
                FILEVAULT_RULE.id,
            )
            .await
            .unwrap()
        );
    }

    // Set parameters, save valid schedule (rejecting invalid intervals), run again -> Passed.
    seed_settings(&pool, &workspace, "priya", &filevault_parameters()).await;
    let (bad_interval, bad_body) =
        scheduled_every(&state, &kandji, &operator, &workspace, "priya", 0, true)
            .await
            .unwrap_err();
    assert_eq!(bad_interval, StatusCode::BAD_REQUEST);
    assert_eq!(bad_body["error"], "invalid_schedule_interval");

    let (sched_status, sched_conn) =
        scheduled_every(&state, &kandji, &operator, &workspace, "priya", 24, true)
            .await
            .unwrap();
    assert_eq!(sched_status, StatusCode::OK);
    assert_eq!(sched_conn["schedule"]["enabled"], true);
    assert_eq!(sched_conn["schedule"]["intervalHours"], 24);

    let (run_status, _) = started(&state, &kandji, &operator, &workspace, "priya")
        .await
        .unwrap();
    assert_eq!(run_status, StatusCode::ACCEPTED);
    recorded_run(&pool, &workspace, 2).await;

    let (_, conn) = shown(&state, &kandji, &operator).await.unwrap();
    assert_eq!(conn["configured"], true);
    assert_eq!(conn["health"], "verified");
    assert_eq!(conn["latestRun"]["outcome"], "passed");
    assert_eq!(conn["permissions"][0]["granted"], true);
    assert_eq!(conn["permissions"][1]["granted"], true);

    {
        let mut conn_db = pool.acquire().await.unwrap();
        assert!(
            rule_scope_decided(
                &mut conn_db,
                &workspace,
                kandji.as_ref().unwrap().api_host(),
                FILEVAULT_RULE.id,
            )
            .await
            .unwrap()
        );
    }

    // Stored receipt replays offline and neither API_TOKEN nor recovery sentinel exists anywhere.
    let stored: sqlx::types::Json<Receipt> = sqlx::query_scalar(
        "SELECT receipt FROM kandji_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored.0.replay(), Some(super::rules::Outcome::Passed));
    let conn_json = serde_json::to_string(&conn).unwrap();
    let receipt_json = serde_json::to_string(&stored.0).unwrap();
    for text in [&conn_json, &receipt_json] {
        assert!(!text.contains(API_TOKEN));
        assert!(!text.contains(RECOVERY_KEY_SENTINEL));
    }

    // Holding a manual claim returns 409 kandji_run_in_progress on a concurrent run_now.
    let mut tx = pool.begin().await.unwrap();
    let claim = claim_now(&mut tx, &workspace).await.unwrap();
    assert!(claim.is_some());
    tx.commit().await.unwrap();
    let (conflict_status, conflict_body) = started(&state, &kandji, &operator, &workspace, "priya")
        .await
        .unwrap_err();
    assert_eq!(conflict_status, StatusCode::CONFLICT);
    assert_eq!(conflict_body["error"], "kandji_run_in_progress");

    // Verify claim_due returns None while lease is held.
    assert!(claim_due(&pool, &workspace).await.unwrap().is_none());

    // Disconnect via inventory router blocks Run now with 409 connector_disconnected.
    let deployment = app(&pool, None).layer(Extension(kandji.clone().unwrap()));
    let cookie = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;
    let (disc_status, _) = post(
        &deployment,
        "/api/connectors/inventory/kandji/disconnect",
        &cookie,
        json!({}),
    )
    .await;
    assert_eq!(disc_status, StatusCode::OK);

    let (disc_run_status, disc_run_body) = post(
        &deployment,
        "/api/connectors/kandji/runs",
        &cookie,
        json!({"workspaceId": workspace, "memberId": "priya"}),
    )
    .await;
    assert_eq!(disc_run_status, StatusCode::CONFLICT);
    assert_eq!(disc_run_body["error"], "connector_disconnected");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn kandji_records_shared_device_roster_consumable_by_crowdstrike_falcon() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let fake_kandji = FakeKandji::start().await;
    let fake_falcon = crate::crowdstrike_falcon::test_support::FakeFalcon::start().await;
    let recent = Utc::now() - Duration::hours(1);

    let (_falcon_dir, falcon_secret) = crate::crowdstrike_falcon::test_support::secret_file();
    let falcon_config = crate::crowdstrike_falcon::Config::fixture(
        &workspace,
        fake_falcon.origin.clone(),
        crate::crowdstrike_falcon::test_support::CLIENT_ID,
        falcon_secret,
    );
    let deployment = app(&pool, None).layer(Extension(falcon_config));
    let operator = sign_in(&pool, &deployment, &workspace, "priya", Role::Operator).await;

    // Seed Falcon settings via test_settings::change.
    {
        let mut tx = pool.begin().await.unwrap();
        test_settings::change(
            &mut tx,
            &workspace,
            crate::crowdstrike_falcon::RULE.id,
            &crate::crowdstrike_falcon::rules::MAX_DAYS_SINCE_LAST_SEEN,
            SettingChange::Operator {
                value: SettingValue::Days { days: 7 },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        test_settings::change(
            &mut tx,
            &workspace,
            crate::crowdstrike_falcon::RULE.id,
            &crate::crowdstrike_falcon::rules::MAX_COMPUTERS_WITHOUT_SERIAL,
            SettingChange::Operator {
                value: SettingValue::Count { count: 0 },
            },
            "priya",
        )
        .await
        .unwrap()
        .unwrap();
        tx.commit().await.unwrap();
    }

    // 1. Complete Kandji run records managed Mac + Windows laptop (excluding unmanaged Mac and
    //    Apple TV) under Provider::Kandji.
    fake_kandji.clear_pages();
    let devices = vec![
        device_json(
            MAC_ENCRYPTED,
            "mac-kandji-1.corp.example",
            Some("Mac"),
            Some("C02KANDJI1"),
            "priya@northwind.example",
            STANDARD_BLUEPRINT_ID,
            Some(true),
            Some(1),
        ),
        device_json(
            WIN_LAPTOP,
            "win-kandji-2.corp.example",
            Some("Windows"),
            Some("WINKANDJI2"),
            "omar@northwind.example",
            STANDARD_BLUEPRINT_ID,
            Some(true),
            Some(1),
        ),
        device_json(
            MAC_UNMANAGED,
            "unmanaged-mac.corp.example",
            Some("Mac"),
            Some("C02UNMG3"),
            "guest@northwind.example",
            STANDARD_BLUEPRINT_ID,
            Some(false),
            Some(1),
        ),
        device_json(
            APPLE_TV,
            "boardroom-apple-tv",
            Some("AppleTV"),
            Some("ATV004"),
            "facilities@northwind.example",
            STANDARD_BLUEPRINT_ID,
            Some(true),
            Some(1),
        ),
    ];
    let fv = vec![filevault_json(
        MAC_ENCRYPTED,
        "mac-kandji-1.corp.example",
        Some("C02KANDJI1"),
        STANDARD_BLUEPRINT_ID,
        Some(true),
        Some(true),
    )];
    fake_kandji.set_device_page(
        0,
        vec![Page::ok(prism_page(0, 300, Some(devices.len()), devices))],
    );
    fake_kandji.set_filevault_page(0, vec![Page::ok(prism_page(0, 300, Some(fv.len()), fv))]);
    let (_kandji_dir, kandji_token) = token_file();
    let kandji_config =
        Config::with_origin_for_test(&workspace, fake_kandji.origin.clone(), kandji_token);
    let collected = observe(
        &kandji_config,
        &filevault_settings_from(&filevault_parameters()),
        deadline(),
    )
    .await;
    {
        let mut tx = pool.begin().await.unwrap();
        store_run(
            &mut tx,
            &kandji_config,
            Trigger::Manual,
            Some("priya"),
            collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }

    let mut conn = pool.acquire().await.unwrap();
    let recorded = device_roster::latest(&mut conn, &workspace)
        .await
        .unwrap()
        .expect("Kandji run must record a shared device roster");
    assert_eq!(recorded.provider, Provider::Kandji);
    assert!(recorded.roster.complete);
    assert_eq!(recorded.roster.devices.len(), 2);
    assert!(
        recorded
            .roster
            .devices
            .iter()
            .any(|d| d.id == MAC_ENCRYPTED && d.platform == Platform::Macos)
    );
    assert!(
        recorded
            .roster
            .devices
            .iter()
            .any(|d| d.id == WIN_LAPTOP && d.platform == Platform::Windows)
    );
    drop(conn);

    // 2. CrowdStrike Falcon reads Kandji's roster, matches both computers by serial, and passes!
    fake_falcon.set(
        crate::crowdstrike_falcon::test_support::HOSTS_FIRST_PAGE,
        vec![crate::crowdstrike_falcon::test_support::Page::ok(
            crate::crowdstrike_falcon::test_support::hosts_page(
                vec![
                    crate::crowdstrike_falcon::test_support::host(
                        "aid-kandji-mac-1",
                        Some("C02KANDJI1"),
                        Some("mac-kandji-1.corp.example"),
                        Some(recent),
                    ),
                    crate::crowdstrike_falcon::test_support::host(
                        "aid-kandji-win-2",
                        Some("WINKANDJI2"),
                        Some("win-kandji-2.corp.example"),
                        Some(recent),
                    ),
                ],
                None,
                None,
                Some(2),
                Vec::new(),
            ),
        )],
    );
    let (status, _) = post(
        &deployment,
        "/api/connectors/crowdstrike-falcon/runs",
        &operator,
        json!({"workspaceId": workspace, "memberId": "priya"}),
    )
    .await;
    assert_eq!(status, StatusCode::ACCEPTED);
    recorded_falcon_runs(&pool, &workspace, 1).await;

    let (_, falcon_conn) = get(&deployment, "/api/connectors/crowdstrike-falcon", &operator).await;
    assert_eq!(falcon_conn["latestRun"]["outcome"], "passed");
    assert_eq!(
        falcon_conn["latestRun"]["assessment"]["rosterSource"],
        "Kandji (Iru)"
    );
    assert_eq!(falcon_conn["latestRun"]["assessment"]["inScope"], 2);
    assert_eq!(falcon_conn["latestRun"]["assessment"]["covered"], 2);

    // 3. Subsequent failed Kandji run (HTTP 403) replaces Kandji's roster with complete = false.
    fake_kandji.set_device_page(0, vec![Page::status(StatusCode::FORBIDDEN)]);
    let failed_collected = observe(
        &kandji_config,
        &filevault_settings_from(&filevault_parameters()),
        deadline(),
    )
    .await;
    {
        let mut tx = pool.begin().await.unwrap();
        store_run(
            &mut tx,
            &kandji_config,
            Trigger::Manual,
            Some("priya"),
            failed_collected,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
    }
    let mut conn = pool.acquire().await.unwrap();
    let replaced = device_roster::latest(&mut conn, &workspace)
        .await
        .unwrap()
        .expect("incomplete Kandji run must still record a device roster");
    assert_eq!(replaced.provider, Provider::Kandji);
    assert!(!replaced.roster.complete);
    assert!(replaced.roster.devices.is_empty());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn kandji_superseded_claim_records_nothing_and_preserves_newer_lease() {
    let pool = pool().await;
    let workspace = access::random_token().unwrap();
    let _operator = session(&pool, &workspace, "priya", Role::Operator).await;

    let fake = FakeKandji::start().await;
    fake.all_passing();
    let (_dir, path) = token_file();
    let config = Config::with_origin_for_test(&workspace, fake.origin.clone(), path);
    seed_settings(&pool, &workspace, "priya", &filevault_parameters()).await;

    // Worker 1 takes claim_fence = 1, then its lease expires before it finishes.
    let mut tx = pool.begin().await.unwrap();
    let first_claim = claim_now(&mut tx, &workspace).await.unwrap().unwrap();
    tx.commit().await.unwrap();

    sqlx::query(
        "UPDATE kandji_check_schedules
         SET lease_until = statement_timestamp() - interval '1 second'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    // Worker 2 supersedes the expired lease with claim_fence = 2.
    let mut tx = pool.begin().await.unwrap();
    let second_claim = claim_now(&mut tx, &workspace).await.unwrap().unwrap();
    tx.commit().await.unwrap();

    let (fence_before, lease_before): (i64, Option<chrono::DateTime<Utc>>) = sqlx::query_as(
        "SELECT claim_fence, lease_until FROM kandji_check_schedules WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(fence_before, 2);
    assert!(lease_before.is_some());

    // Worker 1 finishes late with its stale claim: must return Superseded, record nothing,
    // and leave Worker 2's lease untouched.
    let stale_result = run(
        &pool,
        &config,
        &first_claim,
        deadline(),
        Trigger::Manual,
        Some("priya"),
    )
    .await;
    assert!(matches!(stale_result, Err(RunError::Superseded)));

    let (fence_after, lease_after): (i64, Option<chrono::DateTime<Utc>>) = sqlx::query_as(
        "SELECT claim_fence, lease_until FROM kandji_check_schedules WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(fence_after, fence_before);
    assert_eq!(lease_after, lease_before);
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM kandji_runs WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM connector_check_records WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM device_rosters WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM connector_health_events WHERE workspace_id = $1",
            &workspace
        )
        .await,
        0
    );

    // Worker 2's active claim records cleanly and releases its own lease.
    let recorded = run(
        &pool,
        &config,
        &second_claim,
        deadline(),
        Trigger::Manual,
        Some("priya"),
    )
    .await;
    assert!(recorded.is_ok());

    let lease_final: Option<chrono::DateTime<Utc>> = sqlx::query_scalar(
        "SELECT lease_until FROM kandji_check_schedules WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(lease_final.is_none());
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM kandji_runs WHERE workspace_id = $1",
            &workspace
        )
        .await,
        1
    );
    assert_eq!(
        count(
            &pool,
            "SELECT count(*) FROM device_rosters WHERE workspace_id = $1",
            &workspace
        )
        .await,
        1
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn kandji_disconnect_serializes_and_fences_in_flight_runs() {
    let pool = pool().await;
    let fake = FakeKandji::start().await;
    fake.all_passing();
    let (_dir, token_path) = token_file();
    crate::test_support::assert_mdm_disconnect_serializes_and_fences_runs(
        pool,
        crate::test_support::MdmRaceTarget::Kandji(fake.origin.clone(), token_path),
        |pool, workspace| async move {
            seed_settings(&pool, &workspace, "priya", &filevault_parameters()).await;
        },
    )
    .await;
}
