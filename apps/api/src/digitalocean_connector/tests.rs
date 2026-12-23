//! End-to-end router tests for the DigitalOcean connector through the real `crate::app` router,
//! PostgreSQL, and `FakeDigitalocean`. No test calls DigitalOcean.

use std::{path::PathBuf, sync::Arc};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{DateTime, Utc};
use open_compliance_core::scratch_database::ScratchDatabase;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::time::{Duration as StdDuration, Instant};
use tower::ServiceExt;

use super::{
    Config,
    test_support::{FakeDigitalocean, claim_due, full_parameters, run_scheduled_once, token_file},
};
use crate::{
    access::Role,
    installation_identity::{self, ConfirmableInstallationMode},
    test_catalog::tests::{app, database, get, sign_in},
};

const MAIN_DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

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

fn router_with_digitalocean(
    pool: &PgPool,
    workspace: &str,
    fake: &FakeDigitalocean,
) -> (Router, Arc<Config>, tempfile::TempDir, PathBuf) {
    let (dir, pat_path) = token_file();
    let config = Config::fixture(workspace, fake.origin.clone(), pat_path.clone());
    let router = app(pool, None).layer(Extension(config.clone()));
    (router, config, dir, pat_path)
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
async fn digitalocean_routes_refuse_unauthenticated_and_non_operator_roles() {
    let pool = database().await;
    let fake = FakeDigitalocean::start().await;
    let workspace = unique_workspace("ws-do-auth");
    let (router, _config, _dir, _pat_path) = router_with_digitalocean(&pool, &workspace, &fake);

    let (status, _) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        None,
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    for role in [Role::Reviewer, Role::Tester, Role::Participant] {
        let cookie = sign_in(&pool, &router, &workspace, &format!("u-{role:?}"), role).await;
        let (get_status, get_body) = get(&router, "/api/connectors/digitalocean", &cookie).await;
        assert_eq!(get_status, StatusCode::FORBIDDEN, "{get_body}");
        assert_eq!(get_body["error"], "role_not_allowed");

        let (post_status, post_body) = post(
            &router,
            "/api/connectors/digitalocean/connect",
            Some(&cookie),
            json!({}),
        )
        .await;
        assert_eq!(post_status, StatusCode::FORBIDDEN, "{post_body}");
        assert_eq!(post_body["error"], "role_not_allowed");
    }

    let other_ws = unique_workspace("ws-do-other");
    let other_op = sign_in(&pool, &router, &other_ws, "other-op", Role::Operator).await;
    let (status, _) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        Some(&other_op),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn digitalocean_target_change_refused_on_verify_and_run_without_rewriting_target() {
    let pool = database().await;
    let fake = FakeDigitalocean::start().await;
    let workspace = unique_workspace("ws-do-target");
    let (router, _config, _dir, _pat_path) = router_with_digitalocean(&pool, &workspace, &fake);
    let operator = sign_in(&pool, &router, &workspace, "op-target", Role::Operator).await;

    let (status, _) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        Some(&operator),
        json!({ "parameters": full_parameters() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Upstream token now points at a different DigitalOcean team
    fake.set_target("team-foreign-2", "Foreign Org");

    // Verify MUST refuse (409), name both targets, preserve stored target_id, and record Revoked with reason = NULL
    let (v_status, v_body) = post(
        &router,
        "/api/connectors/digitalocean/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(v_status, StatusCode::CONFLICT, "{v_body}");
    assert_eq!(v_body["error"], "digitalocean_target_changed");
    assert_eq!(v_body["storedTargetId"], "team-northwind-1");
    assert_eq!(v_body["observedTargetId"], "team-foreign-2");

    let stored_target: String = sqlx::query_scalar(
        "SELECT target_id FROM digitalocean_connections WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored_target, "team-northwind-1");

    let (health_state, health_reason): (String, Option<String>) = sqlx::query_as(
        "SELECT state, reason FROM connector_health_events
         WHERE workspace_id = $1 AND provider = 'digitalocean'
         ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(health_state, "revoked");
    assert_eq!(health_reason, None);

    // Run now MUST also refuse (409), name both targets, keep stored target_id, and record zero foreign checks
    let (r_status, r_body) = post(
        &router,
        "/api/connectors/digitalocean/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(r_status, StatusCode::CONFLICT, "{r_body}");
    assert_eq!(r_body["error"], "digitalocean_target_changed");
    assert_eq!(r_body["storedTargetId"], "team-northwind-1");
    assert_eq!(r_body["observedTargetId"], "team-foreign-2");

    let runs_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM digitalocean_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(runs_count, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn digitalocean_verify_in_flight_disconnect_race_returns_409_without_writing() {
    let pool = database().await;
    let fake = FakeDigitalocean::start().await;
    let workspace = unique_workspace("ws-do-vdisc");
    let (router, _config, _dir, _pat_path) = router_with_digitalocean(&pool, &workspace, &fake);
    let operator = sign_in(&pool, &router, &workspace, "op-vdisc", Role::Operator).await;

    let (status, _) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Pause /v2/account during verify, disconnect via inventory while verify is in flight, then release
    let (arrived, release) = fake.pause_on("/v2/account");
    let router_for_verify = router.clone();
    let op_for_verify = operator.clone();
    let verify_task = tokio::spawn(async move {
        post(
            &router_for_verify,
            "/api/connectors/digitalocean/verify",
            Some(&op_for_verify),
            json!({}),
        )
        .await
    });

    arrived.notified().await;

    let (disc_status, _) = post(
        &router,
        "/api/connectors/inventory/digitalocean/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(disc_status, StatusCode::OK);

    release.notify_one();
    let (v_status, v_body) = verify_task.await.unwrap();
    assert_eq!(v_status, StatusCode::CONFLICT, "{v_body}");
    assert_eq!(v_body["error"], "connector_disconnected");

    // Health must remain not_configured (verify wrote nothing after disconnect)
    let latest_health: String = sqlx::query_scalar(
        "SELECT state FROM connector_health_events
         WHERE workspace_id = $1 AND provider = 'digitalocean'
         ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(latest_health, "not_configured");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn digitalocean_concurrent_run_409_disconnect_race_and_scheduled_claim_due() {
    let pool = database().await;
    let fake = FakeDigitalocean::start().await;
    let workspace = unique_workspace("ws-do-race");
    let (router, config, _dir, _pat_path) = router_with_digitalocean(&pool, &workspace, &fake);
    let operator = sign_in(&pool, &router, &workspace, "op-race", Role::Operator).await;

    let (conn_status, _) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        Some(&operator),
        json!({ "parameters": full_parameters() }),
    )
    .await;
    assert_eq!(conn_status, StatusCode::OK);

    // 1. Concurrent run_now must return 409 digitalocean_run_in_progress
    let (arrived, release) = fake.pause_on("/v2/firewalls?per_page=200&page=1");
    let r1 = router.clone();
    let o1 = operator.clone();
    let run1 = tokio::spawn(async move {
        post(
            &r1,
            "/api/connectors/digitalocean/runs",
            Some(&o1),
            json!({}),
        )
        .await
    });
    arrived.notified().await;

    let (conflict_status, conflict_body) = post(
        &router,
        "/api/connectors/digitalocean/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(conflict_status, StatusCode::CONFLICT, "{conflict_body}");
    assert_eq!(conflict_body["error"], "digitalocean_run_in_progress");

    release.notify_one();
    let (run1_status, _) = run1.await.unwrap();
    assert_eq!(run1_status, StatusCode::OK);

    // 2. Disconnect during an in-flight run returns 409 and records no post-disconnect run
    let (arrived2, release2) = fake.pause_on("/v2/firewalls?per_page=200&page=1");
    let r2 = router.clone();
    let o2 = operator.clone();
    let run2 = tokio::spawn(async move {
        post(
            &r2,
            "/api/connectors/digitalocean/runs",
            Some(&o2),
            json!({}),
        )
        .await
    });
    arrived2.notified().await;

    let (disc_status, _) = post(
        &router,
        "/api/connectors/digitalocean/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(disc_status, StatusCode::OK);

    release2.notify_one();
    let (run2_status, run2_body) = run2.await.unwrap();
    assert_eq!(run2_status, StatusCode::CONFLICT, "{run2_body}");
    assert_eq!(run2_body["error"], "connector_disconnected");

    let runs_after_race: i64 =
        sqlx::query_scalar("SELECT count(*) FROM digitalocean_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(runs_after_race, 1);

    // 3. Reconnect, enable schedule, force due -> run_scheduled_once executes cleanly
    assert_eq!(
        post(
            &router,
            "/api/connectors/digitalocean/connect",
            Some(&operator),
            json!({ "parameters": full_parameters() }),
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        post(
            &router,
            "/api/connectors/digitalocean/schedule",
            Some(&operator),
            json!({ "intervalHours": 24, "enabled": true }),
        )
        .await
        .0,
        StatusCode::OK
    );
    sqlx::query(
        "UPDATE digitalocean_check_schedules
         SET next_due_at = statement_timestamp() - interval '1 hour', lease_until = NULL
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let ran = run_scheduled_once(&pool, &config)
        .await
        .expect("scheduled run succeeds");
    assert!(ran);
    let runs_after_sched: i64 =
        sqlx::query_scalar("SELECT count(*) FROM digitalocean_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(runs_after_sched, 2);

    // 4. 319-18: While disconnected in connector_inventory, claim_due MUST NOT claim or advance next_due_at
    sqlx::query(
        "UPDATE connector_inventory
         SET disconnected_at = statement_timestamp(),
             disconnected_by_member_id = updated_by_member_id
         WHERE workspace_id = $1 AND provider = 'digitalocean'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE digitalocean_check_schedules
         SET next_due_at = statement_timestamp() - interval '2 hours', lease_until = NULL
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let due_before: DateTime<Utc> = sqlx::query_scalar(
        "SELECT next_due_at FROM digitalocean_check_schedules WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();

    assert!(!claim_due(&pool, &workspace).await.unwrap());

    let due_after: DateTime<Utc> = sqlx::query_scalar(
        "SELECT next_due_at FROM digitalocean_check_schedules WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        due_before, due_after,
        "claim_due must not advance next_due_at while disconnected"
    );
}

async fn wait_until_blocked_on(pool: &PgPool, holder_pid: i32) {
    let deadline = Instant::now() + StdDuration::from_secs(5);
    loop {
        let blocked: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                 SELECT 1 FROM pg_stat_activity
                 WHERE $1::int4 = ANY(pg_blocking_pids(pid))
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
            Instant::now() < deadline,
            "timed out waiting for concurrent writer to block on holder pid {holder_pid}"
        );
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn digitalocean_canonical_lock_order_avoids_deadlock_between_writers() {
    let pool = database().await;
    let fake = FakeDigitalocean::start().await;
    let workspace = unique_workspace("ws-do-lock");
    let (router, _config, _dir, _pat_path) = router_with_digitalocean(&pool, &workspace, &fake);
    let operator = sign_in(&pool, &router, &workspace, "op-lock", Role::Operator).await;

    // Seed connector_inventory, digitalocean_connections, and digitalocean_check_schedules rows.
    let (status, _) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        Some(&operator),
        json!({ "parameters": full_parameters() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post(
        &router,
        "/api/connectors/digitalocean/schedule",
        Some(&operator),
        json!({ "intervalHours": 24, "enabled": true }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Direction 1: Simulate `verify` / `store_collected_run` holding `FOR SHARE` on
    // `connector_inventory` before locking `digitalocean_connections` and
    // `digitalocean_check_schedules` `FOR UPDATE`, concurrently with `/connect`, `/disconnect`,
    // and `/api/connectors/inventory/digitalocean/disconnect`. Any writer locking
    // `digitalocean_connections` before `connector_inventory` triggers an immediate PostgreSQL
    // AB-BA deadlock (`40P01`).
    for path in [
        "/api/connectors/digitalocean/connect",
        "/api/connectors/digitalocean/disconnect",
        "/api/connectors/inventory/digitalocean/disconnect",
    ] {
        let (reconn, _) = post(
            &router,
            "/api/connectors/digitalocean/connect",
            Some(&operator),
            json!({ "parameters": full_parameters() }),
        )
        .await;
        assert_eq!(reconn, StatusCode::OK, "setup before {path}");

        let mut holder = pool.begin().await.unwrap();
        let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(&mut *holder)
            .await
            .unwrap();
        sqlx::query(
            "SELECT 1 FROM connector_inventory
             WHERE workspace_id = $1 AND provider = 'digitalocean' FOR SHARE",
        )
        .bind(&workspace)
        .fetch_one(&mut *holder)
        .await
        .unwrap();

        let writer = tokio::spawn({
            let router = router.clone();
            let operator = operator.clone();
            let path = path.to_owned();
            async move { post(&router, &path, Some(&operator), json!({})).await }
        });

        wait_until_blocked_on(&pool, holder_pid).await;

        // Acquire the remaining tables in canonical order while the writer waits on
        // `connector_inventory`. Must succeed without AB-BA deadlock.
        let _fence: i64 = sqlx::query_scalar(
            "SELECT claim_fence FROM digitalocean_connections
             WHERE workspace_id = $1 FOR UPDATE",
        )
        .bind(&workspace)
        .fetch_one(&mut *holder)
        .await
        .expect("canonical lock order must not deadlock on digitalocean_connections");
        let _sched_fence: i64 = sqlx::query_scalar(
            "SELECT claim_fence FROM digitalocean_check_schedules
             WHERE workspace_id = $1 FOR UPDATE",
        )
        .bind(&workspace)
        .fetch_one(&mut *holder)
        .await
        .expect("canonical lock order must not deadlock on digitalocean_check_schedules");
        holder.commit().await.unwrap();

        let (writer_status, writer_body) = writer.await.unwrap();
        assert_eq!(
            writer_status,
            StatusCode::OK,
            "{path} must serialize cleanly without 500/deadlock: {writer_body}"
        );
    }

    // Direction 2: Reconnect, hold `FOR UPDATE` on `connector_inventory` (as disconnect/connect
    // do first), let an in-flight `run_now` finish HTTP and enter `store_collected_run`, then lock
    // `digitalocean_connections` and `digitalocean_check_schedules` `FOR UPDATE`. Must serialize
    // cleanly without deadlock.
    let (reconn, _) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        Some(&operator),
        json!({ "parameters": full_parameters() }),
    )
    .await;
    assert_eq!(reconn, StatusCode::OK);

    let (arrived, release) = fake.pause_on("/v2/firewalls?per_page=200&page=1");
    let run_task = tokio::spawn({
        let router = router.clone();
        let operator = operator.clone();
        async move {
            post(
                &router,
                "/api/connectors/digitalocean/runs",
                Some(&operator),
                json!({}),
            )
            .await
        }
    });
    arrived.notified().await;

    let mut holder = pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *holder)
        .await
        .unwrap();
    sqlx::query(
        "SELECT 1 FROM connector_inventory
         WHERE workspace_id = $1 AND provider = 'digitalocean' FOR UPDATE",
    )
    .bind(&workspace)
    .fetch_one(&mut *holder)
    .await
    .unwrap();
    release.notify_one();

    wait_until_blocked_on(&pool, holder_pid).await;

    let _fence: i64 = sqlx::query_scalar(
        "SELECT claim_fence FROM digitalocean_connections WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(&workspace)
    .fetch_one(&mut *holder)
    .await
    .expect("store_collected_run must wait on connector_inventory before locking connection");
    let _sched_fence: i64 = sqlx::query_scalar(
        "SELECT claim_fence FROM digitalocean_check_schedules WHERE workspace_id = $1 FOR UPDATE",
    )
    .bind(&workspace)
    .fetch_one(&mut *holder)
    .await
    .expect("store_collected_run must wait on connector_inventory before locking schedule");
    holder.commit().await.unwrap();

    let (run_status, run_body) = run_task.await.unwrap();
    assert_eq!(
        run_status,
        StatusCode::OK,
        "in-flight run must serialize cleanly without deadlock: {run_body}"
    );
}

async fn with_isolated_db<F, Fut>(body: F)
where
    F: FnOnce(PgPool) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let base_url = std::env::var(MAIN_DATABASE).unwrap();
    ScratchDatabase::run_with_max_connections(
        ScratchDatabase::migrated(&base_url, &open_compliance_migrations::MIGRATOR),
        "oc_do_pause",
        6,
        |pool| async move {
            body(pool).await;
        },
    )
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn digitalocean_mid_flight_connect_fence_and_paused_claim_due() {
    // Part 1: Mid-flight `/connect` bumps `claim_fence`; the in-flight run MUST be refused with
    // `409 digitalocean_connection_changed`, record zero runs, and release its lease cleanly.
    let pool = database().await;
    let fake = FakeDigitalocean::start().await;
    let workspace = unique_workspace("ws-do-fence");
    let (router, _config, _dir, _pat_path) = router_with_digitalocean(&pool, &workspace, &fake);
    let operator = sign_in(&pool, &router, &workspace, "op-fence", Role::Operator).await;

    let (status, _) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        Some(&operator),
        json!({ "parameters": full_parameters() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let (arrived, release) = fake.pause_on("/v2/firewalls?per_page=200&page=1");
    let run_task = tokio::spawn({
        let router = router.clone();
        let operator = operator.clone();
        async move {
            post(
                &router,
                "/api/connectors/digitalocean/runs",
                Some(&operator),
                json!({}),
            )
            .await
        }
    });
    arrived.notified().await;

    // Reconnect mid-flight to rotate `digitalocean_connections.claim_fence`.
    let (reconn_status, reconn_body) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        Some(&operator),
        json!({ "parameters": full_parameters() }),
    )
    .await;
    assert_eq!(reconn_status, StatusCode::OK, "{reconn_body}");

    release.notify_one();
    let (run_status, run_body) = run_task.await.unwrap();
    assert_eq!(run_status, StatusCode::CONFLICT, "{run_body}");
    assert_eq!(run_body["error"], "digitalocean_connection_changed");

    let runs_written: i64 =
        sqlx::query_scalar("SELECT count(*) FROM digitalocean_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(runs_written, 0);

    // Lease was released cleanly, so a subsequent run succeeds.
    let (retry_status, retry_body) = post(
        &router,
        "/api/connectors/digitalocean/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(retry_status, StatusCode::OK, "{retry_body}");

    // Part 2: Restored-installation pause (`is_paused_held`) prevents `claim_due` and
    // `run_scheduled_once` from claiming or making outbound calls, without advancing `next_due_at`.
    // Uses an isolated disposable DB so singleton `installation_identity` never affects parallel tests.
    with_isolated_db(|isolated_pool| async move {
        let iso_fake = FakeDigitalocean::start().await;
        let iso_ws = unique_workspace("ws-do-paused");
        let (iso_router, iso_config, _iso_dir, _iso_pat) =
            router_with_digitalocean(&isolated_pool, &iso_ws, &iso_fake);
        let iso_op = sign_in(
            &isolated_pool,
            &iso_router,
            &iso_ws,
            "op-pause",
            Role::Operator,
        )
        .await;

        assert_eq!(
            post(
                &iso_router,
                "/api/connectors/digitalocean/connect",
                Some(&iso_op),
                json!({ "parameters": full_parameters() }),
            )
            .await
            .0,
            StatusCode::OK
        );
        assert_eq!(
            post(
                &iso_router,
                "/api/connectors/digitalocean/schedule",
                Some(&iso_op),
                json!({ "intervalHours": 24, "enabled": true }),
            )
            .await
            .0,
            StatusCode::OK
        );
        sqlx::query(
            "UPDATE digitalocean_check_schedules
             SET next_due_at = statement_timestamp() - interval '2 hours', lease_until = NULL
             WHERE workspace_id = $1",
        )
        .bind(&iso_ws)
        .execute(&isolated_pool)
        .await
        .unwrap();

        let mut tx = isolated_pool.begin().await.unwrap();
        installation_identity::mark_restored(&mut tx, Utc::now(), None)
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let due_before: DateTime<Utc> = sqlx::query_scalar(
            "SELECT next_due_at FROM digitalocean_check_schedules WHERE workspace_id = $1",
        )
        .bind(&iso_ws)
        .fetch_one(&isolated_pool)
        .await
        .unwrap();
        let hits_before = iso_fake.hits("/v2/account");

        assert!(
            !claim_due(&isolated_pool, &iso_ws).await.unwrap(),
            "claim_due must return None while installation collection is paused"
        );
        assert!(
            !run_scheduled_once(&isolated_pool, &iso_config)
                .await
                .unwrap(),
            "run_scheduled_once must skip while installation collection is paused"
        );
        assert_eq!(
            iso_fake.hits("/v2/account"),
            hits_before,
            "paused scheduled run must make zero outbound DigitalOcean calls"
        );
        let due_after: DateTime<Utc> = sqlx::query_scalar(
            "SELECT next_due_at FROM digitalocean_check_schedules WHERE workspace_id = $1",
        )
        .bind(&iso_ws)
        .fetch_one(&isolated_pool)
        .await
        .unwrap();
        assert_eq!(
            due_before, due_after,
            "claim_due must not advance next_due_at while paused"
        );

        // Confirming production resumes collection so `claim_due` succeeds.
        let mut tx = isolated_pool.begin().await.unwrap();
        installation_identity::confirm(
            &mut tx,
            ConfirmableInstallationMode::Production,
            "op-pause",
            Some(ORIGIN),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

        assert!(
            claim_due(&isolated_pool, &iso_ws).await.unwrap(),
            "claim_due must claim due schedule after production confirmation"
        );
    })
    .await;
}
