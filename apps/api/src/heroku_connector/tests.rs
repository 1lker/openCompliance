//! End-to-end router tests for the Heroku connector through the real `crate::app` router,
//! PostgreSQL, and `FakeHeroku`. No test calls Heroku.

use std::{path::PathBuf, sync::Arc, time::Duration};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{DateTime, Utc};
use open_compliance_core::{
    installation_identity::{self, ConfirmableInstallationMode},
    scratch_database::ScratchDatabase,
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::sync::Notify;
use tower::ServiceExt;

use super::{
    Config,
    test_support::{
        FakeHeroku, Page, TOKEN, claim_due_and_run_scheduled, northwind_parameters, try_claim_due,
        write_token_file,
    },
};
use crate::{
    access::Role,
    connector_contract::LiveProbeOutcome,
    test_catalog::tests::{app, database, get, sign_in},
};

const ORIGIN: &str = "http://127.0.0.1:3000";

async fn post(app: &Router, path: &str, cookie: Option<&str>, body: Value) -> (StatusCode, Value) {
    let mut builder = Request::post(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(body.to_string())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 4 * 1024 * 1024)
        .await
        .unwrap();
    let value = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&bytes).into_owned()))
    };
    (status, value)
}

fn router_with_heroku(
    pool: &PgPool,
    workspace: &str,
    fake: &FakeHeroku,
    token_file: PathBuf,
) -> (Router, Arc<Config>) {
    let config = Config::fixture(workspace, fake.origin.clone(), token_file);
    let router = app(pool, None).layer(Extension(config.clone()));
    (router, config)
}

fn unique_workspace(prefix: &str) -> String {
    format!(
        "{prefix}-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn heroku_routes_refuse_unauthenticated_and_non_operator_roles() {
    let pool = database().await;
    let fake = FakeHeroku::start_northwind().await;
    let dir = tempfile::tempdir().unwrap();
    let token_file = write_token_file(dir.path(), TOKEN);
    let workspace = unique_workspace("ws-heroku-auth");
    let (router, _) = router_with_heroku(&pool, &workspace, &fake, token_file);

    // Unauthenticated -> 401
    let (status, _) = post(&router, "/api/connectors/heroku/connect", None, json!({})).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Reviewer, Tester, and Participant -> 403 role_not_allowed
    for role in [Role::Reviewer, Role::Tester, Role::Participant] {
        let cookie = sign_in(&pool, &router, &workspace, &format!("u-{role:?}"), role).await;
        let (get_status, get_body) = get(&router, "/api/connectors/heroku", &cookie).await;
        assert_eq!(get_status, StatusCode::FORBIDDEN, "{get_body}");
        assert_eq!(get_body["error"], "role_not_allowed");

        let (post_status, post_body) = post(
            &router,
            "/api/connectors/heroku/connect",
            Some(&cookie),
            json!({}),
        )
        .await;
        assert_eq!(post_status, StatusCode::FORBIDDEN, "{post_body}");
        assert_eq!(post_body["error"], "role_not_allowed");
    }

    // Operator in another workspace -> 404 on connect
    let other_ws = unique_workspace("ws-heroku-other");
    let other_op = sign_in(&pool, &router, &other_ws, "other-op", Role::Operator).await;
    let (status, _) = post(
        &router,
        "/api/connectors/heroku/connect",
        Some(&other_op),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn heroku_connect_and_schedule_reject_body_token_bad_secret_files_and_out_of_range_params() {
    let pool = database().await;
    let fake = FakeHeroku::start_northwind().await;
    let dir = tempfile::tempdir().unwrap();
    let token_file = write_token_file(dir.path(), TOKEN);
    let workspace = unique_workspace("ws-heroku-val");
    let (router, _) = router_with_heroku(&pool, &workspace, &fake, token_file.clone());
    let operator = sign_in(&pool, &router, &workspace, "op-val", Role::Operator).await;

    // 1. Request body carrying raw `token` is refused (400) and never stored.
    let (status, body) = post(
        &router,
        "/api/connectors/heroku/connect",
        Some(&operator),
        json!({ "token": TOKEN }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_request");
    let count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM heroku_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(count, 0);

    // 2. Out-of-range numeric parameters (including u32::MAX) are rejected with 400 naming param.
    for (params, expected_error) in [
        (
            json!({ "minIpv4PrefixLength": 33 }),
            "invalid_min_ipv4_prefix_length",
        ),
        (
            json!({ "minArchiveMonths": u32::MAX }),
            "invalid_min_archive_months",
        ),
        (
            json!({ "minCertDaysRemaining": u32::MAX }),
            "invalid_min_cert_days_remaining",
        ),
        (
            json!({ "leaverGraceDays": u32::MAX }),
            "invalid_leaver_grace_days",
        ),
        (
            json!({ "maxTokenAgeDays": u32::MAX }),
            "invalid_max_token_age_days",
        ),
    ] {
        let (status, err_body) = post(
            &router,
            "/api/connectors/heroku/connect",
            Some(&operator),
            json!({ "parameters": params }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{err_body}");
        assert_eq!(err_body["error"], expected_error, "{err_body}");
    }

    // 3. Unreadable / missing / non-regular secret files fail connect with 409 heroku_token_unreadable.
    let missing_router = router_with_heroku(
        &pool,
        &workspace,
        &fake,
        dir.path().join("missing-heroku-token"),
    )
    .0;
    let (status, body) = post(
        &missing_router,
        "/api/connectors/heroku/connect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "heroku_token_unreadable");

    let dir_router = router_with_heroku(&pool, &workspace, &fake, dir.path().to_path_buf()).0;
    let (status, body) = post(
        &dir_router,
        "/api/connectors/heroku/connect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "heroku_token_unreadable");

    let empty_file = dir.path().join("empty-token");
    std::fs::write(&empty_file, " \n").unwrap();
    let empty_router = router_with_heroku(&pool, &workspace, &fake, empty_file).0;
    let (status, body) = post(
        &empty_router,
        "/api/connectors/heroku/connect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "heroku_token_unreadable");

    // 4. Connect cleanly via server-side token file, then verify /schedule also rejects u32::MAX.
    let (status, connected) = post(
        &router,
        "/api/connectors/heroku/connect",
        Some(&operator),
        json!({ "parameters": northwind_parameters() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connected}");

    let (status, body) = post(
        &router,
        "/api/connectors/heroku/schedule",
        Some(&operator),
        json!({
            "intervalHours": 24,
            "enabled": true,
            "parameters": { "minArchiveMonths": u32::MAX }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_min_archive_months");

    let (status, body) = post(
        &router,
        "/api/connectors/heroku/schedule",
        Some(&operator),
        json!({
            "intervalHours": 24,
            "enabled": true,
            "parameters": { "minIpv4PrefixLength": 33 }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_min_ipv4_prefix_length");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn heroku_concurrency_verify_disconnect_race_in_progress_409_and_scheduled_run() {
    let pool = database().await;
    let fake = FakeHeroku::start_northwind().await;
    let dir = tempfile::tempdir().unwrap();
    let token_file = write_token_file(dir.path(), TOKEN);
    let workspace = unique_workspace("ws-heroku-race");
    let (router, config) = router_with_heroku(&pool, &workspace, &fake, token_file);
    let operator = sign_in(&pool, &router, &workspace, "op-race", Role::Operator).await;

    // Connect initially.
    let (status, body) = post(
        &router,
        "/api/connectors/heroku/connect",
        Some(&operator),
        json!({ "parameters": northwind_parameters() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // 1. In-flight POST /verify racing with POST /api/connectors/inventory/heroku/disconnect ->
    // returns 409 connector_disconnected without writing Verified health.
    let verify_hit = Arc::new(Notify::new());
    let verify_release = Arc::new(Notify::new());
    fake.set_gate("/account", verify_hit.clone(), verify_release.clone());

    let verify_router = router.clone();
    let verify_cookie = operator.clone();
    let verify_task = tokio::spawn(async move {
        post(
            &verify_router,
            "/api/connectors/heroku/verify",
            Some(&verify_cookie),
            json!({}),
        )
        .await
    });
    verify_hit.notified().await;

    let (disc_status, disc_body) = post(
        &router,
        "/api/connectors/inventory/heroku/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(disc_status, StatusCode::OK, "{disc_body}");
    verify_release.notify_one();

    let (verify_status, verify_body) = verify_task.await.unwrap();
    assert_eq!(verify_status, StatusCode::CONFLICT, "{verify_body}");
    assert_eq!(verify_body["error"], "connector_disconnected");

    let latest_health: String = sqlx::query_scalar(
        "SELECT state FROM connector_health_events
         WHERE workspace_id = $1 AND provider = 'heroku'
         ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(latest_health, "not_configured");

    // 2. Reconnect, gate POST /runs in flight, prove concurrent POST /runs returns 409
    // heroku_run_in_progress, and prove in-flight inventory disconnect makes the first run return
    // 409 connector_disconnected without recording a heroku_runs row.
    let (status, body) = post(
        &router,
        "/api/connectors/heroku/connect",
        Some(&operator),
        json!({ "parameters": northwind_parameters() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let run_hit = Arc::new(Notify::new());
    let run_release = Arc::new(Notify::new());
    fake.set_gate("/teams", run_hit.clone(), run_release.clone());

    let run_router = router.clone();
    let run_cookie = operator.clone();
    let run_task = tokio::spawn(async move {
        post(
            &run_router,
            "/api/connectors/heroku/runs",
            Some(&run_cookie),
            json!({}),
        )
        .await
    });
    run_hit.notified().await;

    // Second concurrent run -> 409 heroku_run_in_progress.
    let (dup_status, dup_body) = post(
        &router,
        "/api/connectors/heroku/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(dup_status, StatusCode::CONFLICT, "{dup_body}");
    assert_eq!(dup_body["error"], "heroku_run_in_progress");

    // Disconnect while first run is in flight -> first run must return 409 connector_disconnected.
    let (disc2_status, _) = post(
        &router,
        "/api/connectors/inventory/heroku/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(disc2_status, StatusCode::OK);
    run_release.notify_one();

    let (first_run_status, first_run_body) = run_task.await.unwrap();
    assert_eq!(first_run_status, StatusCode::CONFLICT, "{first_run_body}");
    assert_eq!(first_run_body["error"], "connector_disconnected");

    let run_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM heroku_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(run_count, 0);

    // 3. Reconnect, enable schedule, mark due, and execute store::claim_due + run_scheduled_claim.
    let (status, body) = post(
        &router,
        "/api/connectors/heroku/connect",
        Some(&operator),
        json!({ "parameters": northwind_parameters() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (sched_status, _) = post(
        &router,
        "/api/connectors/heroku/schedule",
        Some(&operator),
        json!({ "intervalHours": 24, "enabled": true }),
    )
    .await;
    assert_eq!(sched_status, StatusCode::OK);
    sqlx::query(
        "UPDATE heroku_check_schedules
         SET next_due_at = now() - interval '5 minutes'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    assert!(claim_due_and_run_scheduled(&pool, &config).await.unwrap());
    let (trigger, complete): (String, bool) = sqlx::query_as(
        "SELECT trigger, complete FROM heroku_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(trigger, "scheduled");
    assert!(complete);

    let next_due: DateTime<Utc> = sqlx::query_scalar(
        "SELECT next_due_at FROM heroku_check_schedules WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(next_due > Utc::now());
}

async fn wait_until_blocked_on(pool: &PgPool, holder_pid: i32) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM pg_stat_activity
                 WHERE datname = current_database()
                   AND $1 = ANY(pg_blocking_pids(pid))
             )",
        )
        .bind(holder_pid)
        .fetch_one(pool)
        .await
        .unwrap();
        if blocked {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for concurrent writer to block on lock held by pid {holder_pid}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn with_isolated_db<F, Fut>(body: F)
where
    F: FnOnce(PgPool) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let base_url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run(&base_url, "oc_heroku_pause", |pool| async move {
        open_compliance_migrations::MIGRATOR
            .run(&pool)
            .await
            .unwrap();
        body(pool).await;
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn heroku_canonical_lock_order_avoids_deadlocks_across_concurrent_writers() {
    let pool = database().await;
    let fake = FakeHeroku::start_northwind().await;
    let dir = tempfile::tempdir().unwrap();
    let token_file = write_token_file(dir.path(), TOKEN);
    let workspace = unique_workspace("ws-heroku-lock-order");
    let (router, _) = router_with_heroku(&pool, &workspace, &fake, token_file);
    let operator = sign_in(&pool, &router, &workspace, "op-lock", Role::Operator).await;

    // Seed initial connection + inventory row + schedule row.
    let (status, body) = post(
        &router,
        "/api/connectors/heroku/connect",
        Some(&operator),
        json!({ "parameters": northwind_parameters() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // 1. Prove `connect`, `disconnect`, and `inventory/disconnect` all acquire
    // `connector_inventory` BEFORE `heroku_connections` (matching `verify` and `persist_run`).
    // Holding `FOR SHARE` on `connector_inventory` while each writer runs would deadlock with
    // `40P01` when the holder next locks `heroku_connections` if any writer locked
    // `heroku_connections` first.
    for (label, path, payload, reconnect_after) in [
        (
            "connect",
            "/api/connectors/heroku/connect",
            json!({ "parameters": northwind_parameters() }),
            false,
        ),
        (
            "disconnect",
            "/api/connectors/heroku/disconnect",
            json!({}),
            true,
        ),
        (
            "inventory/disconnect",
            "/api/connectors/inventory/heroku/disconnect",
            json!({}),
            true,
        ),
    ] {
        let mut tx_ab = pool.begin().await.unwrap();
        let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *tx_ab)
            .await
            .unwrap();
        // Step A (same first lock as `verify` and `persist_run`): `FOR SHARE` on inventory.
        let _: bool = sqlx::query_scalar(
            "SELECT disconnected_at IS NOT NULL FROM connector_inventory
             WHERE workspace_id = $1 AND provider = 'heroku' FOR SHARE",
        )
        .bind(&workspace)
        .fetch_one(&mut *tx_ab)
        .await
        .unwrap();

        let task_router = router.clone();
        let task_cookie = operator.clone();
        let writer_task =
            tokio::spawn(
                async move { post(&task_router, path, Some(&task_cookie), payload).await },
            );

        wait_until_blocked_on(&pool, holder_pid).await;

        // Step B (same second lock as `verify` and `persist_run`): `FOR UPDATE` on connection.
        let fence: Option<i64> = sqlx::query_scalar(
            "SELECT claim_fence FROM heroku_connections WHERE workspace_id = $1 FOR UPDATE",
        )
        .bind(&workspace)
        .fetch_optional(&mut *tx_ab)
        .await
        .unwrap_or_else(|err| panic!("lock-order deadlock during {label}: {err}"));
        assert!(fence.is_some(), "expected active connection during {label}");
        tx_ab.commit().await.unwrap();

        let (writer_status, writer_body) = writer_task.await.unwrap();
        assert_eq!(
            writer_status,
            StatusCode::OK,
            "{label} failed under concurrent canonical lock order: {writer_body}"
        );

        if reconnect_after {
            let (reconn_status, reconn_body) = post(
                &router,
                "/api/connectors/heroku/connect",
                Some(&operator),
                json!({ "parameters": northwind_parameters() }),
            )
            .await;
            assert_eq!(reconn_status, StatusCode::OK, "{reconn_body}");
        }
    }

    // 2. Prove `persist_run` locks `heroku_connections` BEFORE `heroku_check_schedules`
    // (matching `configure_schedule` and `disconnect_from_inventory`).
    let (sched_status, _) = post(
        &router,
        "/api/connectors/heroku/schedule",
        Some(&operator),
        json!({ "intervalHours": 24, "enabled": true }),
    )
    .await;
    assert_eq!(sched_status, StatusCode::OK);

    let run_hit = Arc::new(Notify::new());
    let run_release = Arc::new(Notify::new());
    fake.set_gate("/teams", run_hit.clone(), run_release.clone());

    let run_router = router.clone();
    let run_cookie = operator.clone();
    let run_task = tokio::spawn(async move {
        post(
            &run_router,
            "/api/connectors/heroku/runs",
            Some(&run_cookie),
            json!({}),
        )
        .await
    });
    run_hit.notified().await;

    let mut tx_sched = pool.begin().await.unwrap();
    let sched_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_sched)
        .await
        .unwrap();
    // Hold `connector_inventory` FOR SHARE (compatible with `persist_run`) and
    // `heroku_connections` FOR UPDATE (same order as `configure_schedule` with parameters).
    let _: bool = sqlx::query_scalar(
        "SELECT disconnected_at IS NOT NULL FROM connector_inventory
         WHERE workspace_id = $1 AND provider = 'heroku' FOR SHARE",
    )
    .bind(&workspace)
    .fetch_one(&mut *tx_sched)
    .await
    .unwrap();
    let _: i64 = sqlx::query_scalar(
        "SELECT claim_fence FROM heroku_connections WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(&workspace)
    .fetch_one(&mut *tx_sched)
    .await
    .unwrap();

    run_release.notify_one();
    wait_until_blocked_on(&pool, sched_pid).await;

    // Now lock `heroku_check_schedules` FOR UPDATE — deadlocks if `persist_run` locked schedules
    // before connections.
    let _: bool = sqlx::query_scalar(
        "SELECT true FROM heroku_check_schedules WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(&workspace)
    .fetch_one(&mut *tx_sched)
    .await
    .expect("persist_run deadlocked against connection -> schedule lock order");
    tx_sched.commit().await.unwrap();

    let (run_status, run_body) = run_task.await.unwrap();
    assert_eq!(run_status, StatusCode::OK, "{run_body}");

    // 3. Head-to-head concurrent HTTP races (`verify` vs `disconnect`, `runs` vs `connect`) must
    // serialize cleanly to 200 or 409 without ever returning 500.
    for round in 0u32..4 {
        let disc_path = if round.is_multiple_of(2) {
            "/api/connectors/heroku/disconnect"
        } else {
            "/api/connectors/inventory/heroku/disconnect"
        };
        let verify_fut = post(
            &router,
            "/api/connectors/heroku/verify",
            Some(&operator),
            json!({}),
        );
        let disc_fut = post(&router, disc_path, Some(&operator), json!({}));
        let (verify_res, disc_res) = tokio::join!(verify_fut, disc_fut);
        assert!(
            matches!(
                verify_res.0,
                StatusCode::OK | StatusCode::NOT_FOUND | StatusCode::CONFLICT
            ),
            "unexpected verify status in round {round}: {verify_res:?}"
        );
        assert_eq!(disc_res.0, StatusCode::OK, "round {round}: {disc_res:?}");

        let (reconn_status, reconn_body) = post(
            &router,
            "/api/connectors/heroku/connect",
            Some(&operator),
            json!({ "parameters": northwind_parameters() }),
        )
        .await;
        assert_eq!(reconn_status, StatusCode::OK, "{reconn_body}");

        let run_fut = post(
            &router,
            "/api/connectors/heroku/runs",
            Some(&operator),
            json!({}),
        );
        let conn_fut = post(
            &router,
            "/api/connectors/heroku/connect",
            Some(&operator),
            json!({ "parameters": northwind_parameters() }),
        );
        let (run_res, conn_res) = tokio::join!(run_fut, conn_fut);
        assert!(
            matches!(run_res.0, StatusCode::OK | StatusCode::CONFLICT),
            "unexpected run status in round {round}: {run_res:?}"
        );
        assert_eq!(conn_res.0, StatusCode::OK, "round {round}: {conn_res:?}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn heroku_claim_due_honors_is_paused_held_on_restored_installation() {
    with_isolated_db(|pool| async move {
        let fake = FakeHeroku::start_northwind().await;
        let dir = tempfile::tempdir().unwrap();
        let token_file = write_token_file(dir.path(), TOKEN);
        let workspace = unique_workspace("ws-heroku-paused");
        let (router, config) = router_with_heroku(&pool, &workspace, &fake, token_file);
        let operator = sign_in(&pool, &router, &workspace, "op-pause", Role::Operator).await;

        let (conn_status, conn_body) = post(
            &router,
            "/api/connectors/heroku/connect",
            Some(&operator),
            json!({ "parameters": northwind_parameters() }),
        )
        .await;
        assert_eq!(conn_status, StatusCode::OK, "{conn_body}");

        let (sched_status, sched_body) = post(
            &router,
            "/api/connectors/heroku/schedule",
            Some(&operator),
            json!({ "intervalHours": 24, "enabled": true }),
        )
        .await;
        assert_eq!(sched_status, StatusCode::OK, "{sched_body}");

        sqlx::query(
            "UPDATE heroku_check_schedules
             SET next_due_at = now() - interval '2 hours', lease_until = NULL
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
        let due_before: DateTime<Utc> = sqlx::query_scalar(
            "SELECT next_due_at FROM heroku_check_schedules WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();

        // Mark this isolated database as freshly restored (collection paused).
        {
            let mut tx = pool.begin().await.unwrap();
            installation_identity::mark_restored(&mut tx, Utc::now(), None)
                .await
                .unwrap();
            tx.commit().await.unwrap();
        }

        let hits_before = fake.hits("/account");
        assert!(!try_claim_due(&pool, &workspace).await.unwrap());
        assert!(!claim_due_and_run_scheduled(&pool, &config).await.unwrap());
        assert_eq!(fake.hits("/account"), hits_before);

        let (due_while_paused, lease_while_paused): (DateTime<Utc>, Option<DateTime<Utc>>) =
            sqlx::query_as(
                "SELECT next_due_at, lease_until FROM heroku_check_schedules WHERE workspace_id = $1",
            )
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(due_while_paused, due_before);
        assert!(lease_while_paused.is_none());

        let runs_while_paused: i64 =
            sqlx::query_scalar("SELECT count(*) FROM heroku_runs WHERE workspace_id = $1")
                .bind(&workspace)
                .fetch_one(&pool)
                .await
                .unwrap();
        assert_eq!(runs_while_paused, 0);

        // Confirm installation as `production` -> `claim_due` resumes and completes the run.
        {
            let mut tx = pool.begin().await.unwrap();
            installation_identity::confirm(
                &mut tx,
                ConfirmableInstallationMode::Production,
                "op-pause",
                Some(ORIGIN),
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        assert!(claim_due_and_run_scheduled(&pool, &config).await.unwrap());
        let (trigger, complete): (String, bool) = sqlx::query_as(
            "SELECT trigger, complete FROM heroku_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(trigger, "scheduled");
        assert!(complete);

        let due_after_resume: DateTime<Utc> = sqlx::query_scalar(
            "SELECT next_due_at FROM heroku_check_schedules WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(due_after_resume > Utc::now());
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn f35_connect_verify_and_probe_live_reject_identity_only_token_lacking_read_scope() {
    let pool = database().await;
    let fake = FakeHeroku::start_northwind().await;
    let dir = tempfile::tempdir().unwrap();
    let token_file = write_token_file(dir.path(), TOKEN);
    let workspace = unique_workspace("ws-heroku-f35-scope");
    let (router, config) = router_with_heroku(&pool, &workspace, &fake, token_file);
    let operator = sign_in(&pool, &router, &workspace, "op-f35", Role::Operator).await;

    // 1. Token carrying `identity` only: `GET /account` returns 200 while `GET /apps` returns 403.
    let scope_403 = || {
        vec![Page::status(
            StatusCode::FORBIDDEN,
            "forbidden",
            "The OAuth token does not have the required scope.",
        )]
    };
    fake.set("/apps", scope_403());

    let (conn_status, conn_body) = post(
        &router,
        "/api/connectors/heroku/connect",
        Some(&operator),
        json!({ "parameters": northwind_parameters() }),
    )
    .await;
    assert_eq!(conn_status, StatusCode::CONFLICT, "{conn_body}");
    assert_eq!(conn_body["error"], "heroku_scope_missing");
    let saved_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM heroku_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(saved_count, 0);
    assert_eq!(
        config.probe_live().await,
        LiveProbeOutcome::CredentialRefused
    );

    // 2. Restore `read` scope (`GET /apps` 200), connect cleanly, then remove `read` scope so
    // `POST /verify` records `Degraded(MissingPermission)` and returns 409 `heroku_scope_missing`.
    fake.set("/apps", vec![Page::ok(json!([]))]);
    let (ok_status, ok_body) = post(
        &router,
        "/api/connectors/heroku/connect",
        Some(&operator),
        json!({ "parameters": northwind_parameters() }),
    )
    .await;
    assert_eq!(ok_status, StatusCode::OK, "{ok_body}");
    assert_eq!(config.probe_live().await, LiveProbeOutcome::Verified);

    fake.set("/apps", scope_403());
    let (verify_status, verify_body) = post(
        &router,
        "/api/connectors/heroku/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(verify_status, StatusCode::CONFLICT, "{verify_body}");
    assert_eq!(verify_body["error"], "heroku_scope_missing");

    let (health_state, health_reason): (String, Option<String>) = sqlx::query_as(
        "SELECT state, reason FROM connector_health_events
         WHERE workspace_id = $1 AND provider = 'heroku'
         ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(health_state, "degraded");
    assert_eq!(health_reason.as_deref(), Some("missing_permission"));
    assert_eq!(
        config.probe_live().await,
        LiveProbeOutcome::CredentialRefused
    );
}
