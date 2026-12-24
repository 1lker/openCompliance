//! End-to-end router tests for the MongoDB Atlas connector through the real `crate::app` router,
//! PostgreSQL, and `FakeMongodbAtlas`. No test calls MongoDB Atlas.

use std::sync::Arc;

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{DateTime, Duration, Utc};
use open_compliance_core::scratch_database::ScratchDatabase;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config,
    test_support::{
        CLIENT_ID, CLIENT_SECRET, FakeMongodbAtlas, ORG_ID, ORG_NAME, claim_due,
        compliant_parameters, run_due_once,
    },
};
use crate::{
    access::Role,
    installation_identity::{self, ConfirmableInstallationMode, InstallationMode},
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

fn router_with_atlas(
    pool: &PgPool,
    workspace: &str,
    fake: &FakeMongodbAtlas,
) -> (Router, tempfile::TempDir, Arc<Config>, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let secret_path = dir.path().join("atlas-secret");
    std::fs::write(&secret_path, format!("{CLIENT_SECRET}\n")).unwrap();
    let config = Config::fixture(
        workspace,
        fake.origin.clone(),
        Some(ORG_ID),
        Some(CLIENT_ID),
        secret_path.clone(),
    );
    let router = app(pool, None).layer(Extension(config.clone()));
    (router, dir, config, secret_path)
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
async fn mongodb_atlas_routes_refuse_unauthenticated_and_non_operator_roles() {
    let pool = database().await;
    let fake = FakeMongodbAtlas::start().await;
    let workspace = unique_workspace("ws-atlas-auth");
    let (router, _dir, _, _) = router_with_atlas(&pool, &workspace, &fake);

    let (status, _) = post(
        &router,
        "/api/connectors/mongodb-atlas/connect",
        None,
        json!({"orgId": ORG_ID, "clientId": CLIENT_ID}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    for role in [Role::Reviewer, Role::Tester, Role::Participant] {
        let cookie = sign_in(&pool, &router, &workspace, &format!("u-{role:?}"), role).await;
        let (get_status, get_body) = get(&router, "/api/connectors/mongodb-atlas", &cookie).await;
        assert_eq!(get_status, StatusCode::FORBIDDEN, "{get_body}");
        assert_eq!(get_body["error"], "role_not_allowed");

        let (post_status, post_body) = post(
            &router,
            "/api/connectors/mongodb-atlas/connect",
            Some(&cookie),
            json!({"orgId": ORG_ID, "clientId": CLIENT_ID}),
        )
        .await;
        assert_eq!(post_status, StatusCode::FORBIDDEN, "{post_body}");
        assert_eq!(post_body["error"], "role_not_allowed");
    }

    let other_ws = unique_workspace("ws-atlas-other");
    let other_op = sign_in(&pool, &router, &other_ws, "other-op", Role::Operator).await;
    let (status, _) = post(
        &router,
        "/api/connectors/mongodb-atlas/connect",
        Some(&other_op),
        json!({"orgId": ORG_ID, "clientId": CLIENT_ID}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn mongodb_atlas_connect_refuses_raw_secret_colon_client_id_unreadable_file_and_invalid_bounds()
 {
    let pool = database().await;
    let fake = FakeMongodbAtlas::start().await;
    let workspace = unique_workspace("ws-atlas-validate");
    let (router, _dir, _, secret_path) = router_with_atlas(&pool, &workspace, &fake);
    let operator = sign_in(&pool, &router, &workspace, "op-val", Role::Operator).await;

    // 319-1: Request body carrying raw `clientSecret` is refused with 400 and never stored.
    let (status, body) = post(
        &router,
        "/api/connectors/mongodb-atlas/connect",
        Some(&operator),
        json!({
            "orgId": ORG_ID,
            "clientId": CLIENT_ID,
            "clientSecret": CLIENT_SECRET
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // 319-1: clientId containing ':' is refused with 400 (RFC 7617 section 2).
    let (status, body) = post(
        &router,
        "/api/connectors/mongodb-atlas/connect",
        Some(&operator),
        json!({
            "orgId": ORG_ID,
            "clientId": "bad:client"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    // 319-3: u32::MAX on bounded numeric parameters returns HTTP 400 naming the parameter.
    for (field, expected_error) in [
        (
            "maxSecretValidityHours",
            "invalid_max_secret_validity_hours",
        ),
        ("leaverGraceDays", "invalid_leaver_grace_days"),
        ("lookbackDays", "invalid_lookback_days"),
        ("minRestoreWindowDays", "invalid_min_restore_window_days"),
        ("maxSnapshotAgeHours", "invalid_max_snapshot_age_hours"),
    ] {
        let (status, body) = post(
            &router,
            "/api/connectors/mongodb-atlas/connect",
            Some(&operator),
            json!({
                "orgId": ORG_ID,
                "clientId": CLIENT_ID,
                "parameters": { field: u32::MAX }
            }),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{field}: {body}");
        assert_eq!(body["error"], expected_error, "{field}: {body}");
    }

    // 319-1: Missing/unreadable server-side secret file refused with 400 and nothing stored.
    std::fs::remove_file(&secret_path).unwrap();
    let (status, body) = post(
        &router,
        "/api/connectors/mongodb-atlas/connect",
        Some(&operator),
        json!({
            "orgId": ORG_ID,
            "clientId": CLIENT_ID
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    let stored_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mongodb_atlas_connections WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored_count, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn mongodb_atlas_in_flight_verify_and_run_races_and_scheduled_collection() {
    let pool = database().await;
    let fake = FakeMongodbAtlas::start().await;
    let workspace = unique_workspace("ws-atlas-races");
    let (router, _dir, config, _) = router_with_atlas(&pool, &workspace, &fake);
    let operator = sign_in(&pool, &router, &workspace, "op-race", Role::Operator).await;

    // Connect initially.
    let (status, _) = post(
        &router,
        "/api/connectors/mongodb-atlas/connect",
        Some(&operator),
        json!({
            "orgId": ORG_ID,
            "clientId": CLIENT_ID,
            "parameters": compliant_parameters()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 1. 319-15: In-flight `verify` racing with inventory disconnect returns 409
    // `connector_disconnected` and does NOT write Verified health or update target.
    let (entered, release) = fake.gate_path(&format!("/api/atlas/v2/orgs/{ORG_ID}"));
    let verify_task = tokio::spawn({
        let router = router.clone();
        let operator = operator.clone();
        async move {
            post(
                &router,
                "/api/connectors/mongodb-atlas/verify",
                Some(&operator),
                json!({}),
            )
            .await
        }
    });
    entered.notified().await;

    let (disc_status, _) = post(
        &router,
        "/api/connectors/inventory/mongodb_atlas/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(disc_status, StatusCode::OK);
    release.notify_one();

    let (v_status, v_body) = verify_task.await.unwrap();
    assert_eq!(v_status, StatusCode::CONFLICT, "{v_body}");
    assert_eq!(v_body["error"], "connector_disconnected");
    let latest_health: String = sqlx::query_scalar(
        "SELECT state FROM connector_health_events
         WHERE workspace_id = $1 AND provider = 'mongodb_atlas'
         ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(latest_health, "not_configured");

    // 2. 319-42: Reconnect; concurrent `run_now` gets 409 `mongodb_atlas_run_in_progress`, and
    // disconnecting mid-run stops the in-flight run from writing.
    let (status, _) = post(
        &router,
        "/api/connectors/mongodb-atlas/connect",
        Some(&operator),
        json!({
            "orgId": ORG_ID,
            "clientId": CLIENT_ID,
            "parameters": compliant_parameters()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (sched_status, _) = post(
        &router,
        "/api/connectors/mongodb-atlas/schedule",
        Some(&operator),
        json!({"intervalHours": 24, "enabled": true}),
    )
    .await;
    assert_eq!(sched_status, StatusCode::OK);

    let (run_entered, run_release) =
        fake.gate_path(&format!("/api/atlas/v2/orgs/{ORG_ID}/settings"));
    let first_run = tokio::spawn({
        let router = router.clone();
        let operator = operator.clone();
        async move {
            post(
                &router,
                "/api/connectors/mongodb-atlas/runs",
                Some(&operator),
                json!({}),
            )
            .await
        }
    });
    run_entered.notified().await;

    let (second_status, second_body) = post(
        &router,
        "/api/connectors/mongodb-atlas/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(second_status, StatusCode::CONFLICT, "{second_body}");
    assert_eq!(second_body["error"], "mongodb_atlas_run_in_progress");

    let (disc_status, _) = post(
        &router,
        "/api/connectors/inventory/mongodb_atlas/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(disc_status, StatusCode::OK);
    run_release.notify_one();

    let (first_status, first_body) = first_run.await.unwrap();
    assert_eq!(first_status, StatusCode::CONFLICT, "{first_body}");
    let runs_written: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mongodb_atlas_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(runs_written, 0);

    // 3. 319-18 & 319-42: `store::claim_due` never advances `next_due_at` while disconnected,
    // and runs scheduled collection end-to-end once reconnected and due.
    let past_due = Utc::now() - Duration::hours(2);
    sqlx::query(
        "UPDATE mongodb_atlas_check_schedules
         SET enabled = true, next_due_at = $2, lease_until = NULL
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .bind(past_due)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(claim_due(&pool, &workspace).await.unwrap(), None);
    let stored_due: DateTime<Utc> = sqlx::query_scalar(
        "SELECT next_due_at FROM mongodb_atlas_check_schedules WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        stored_due.timestamp(),
        past_due.timestamp(),
        "claim_due must never advance next_due_at while disconnected"
    );

    // Reconnect, make schedule due, and run one scheduled cycle via `run_due_once`.
    let (status, _) = post(
        &router,
        "/api/connectors/mongodb-atlas/connect",
        Some(&operator),
        json!({
            "orgId": ORG_ID,
            "clientId": CLIENT_ID,
            "parameters": compliant_parameters()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (sched_status, _) = post(
        &router,
        "/api/connectors/mongodb-atlas/schedule",
        Some(&operator),
        json!({"intervalHours": 24, "enabled": true}),
    )
    .await;
    assert_eq!(sched_status, StatusCode::OK);
    sqlx::query(
        "UPDATE mongodb_atlas_check_schedules
         SET next_due_at = $2, lease_until = NULL
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .bind(past_due)
    .execute(&pool)
    .await
    .unwrap();

    assert!(run_due_once(&pool, &config).await.unwrap());
    assert!(!run_due_once(&pool, &config).await.unwrap());

    let (trigger, complete): (String, bool) = sqlx::query_as(
        "SELECT trigger, complete FROM mongodb_atlas_runs
         WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(trigger, "scheduled");
    assert!(complete);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn mongodb_atlas_mid_flight_connect_claim_fence_rejects_stale_run_and_verify() {
    let pool = database().await;
    let fake = FakeMongodbAtlas::start().await;
    let workspace = unique_workspace("ws-atlas-fence");
    let (router, _dir, _, _) = router_with_atlas(&pool, &workspace, &fake);
    let operator = sign_in(&pool, &router, &workspace, "op-fence", Role::Operator).await;

    let (status, _) = post(
        &router,
        "/api/connectors/mongodb-atlas/connect",
        Some(&operator),
        json!({
            "orgId": ORG_ID,
            "clientId": CLIENT_ID,
            "parameters": compliant_parameters()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // 1. Mid-flight `/connect` during `/runs` bumps `mongodb_atlas_connections.claim_fence`:
    // the stale run must be rejected with 409 `mongodb_atlas_not_connected`, write zero runs or
    // check records, and release its lease.
    let (run_entered, run_release) =
        fake.gate_path(&format!("/api/atlas/v2/orgs/{ORG_ID}/settings"));
    let run_task = tokio::spawn({
        let router = router.clone();
        let operator = operator.clone();
        async move {
            post(
                &router,
                "/api/connectors/mongodb-atlas/runs",
                Some(&operator),
                json!({}),
            )
            .await
        }
    });
    run_entered.notified().await;

    let (reconn_status, reconn_body) = post(
        &router,
        "/api/connectors/mongodb-atlas/connect",
        Some(&operator),
        json!({
            "orgId": ORG_ID,
            "clientId": CLIENT_ID,
            "parameters": compliant_parameters()
        }),
    )
    .await;
    assert_eq!(reconn_status, StatusCode::OK, "{reconn_body}");
    run_release.notify_one();

    let (run_status, run_body) = run_task.await.unwrap();
    assert_eq!(run_status, StatusCode::CONFLICT, "{run_body}");
    assert_eq!(run_body["error"], "mongodb_atlas_not_connected");

    let runs_written: i64 =
        sqlx::query_scalar("SELECT count(*) FROM mongodb_atlas_runs WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(runs_written, 0);
    let checks_written: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_check_records
         WHERE workspace_id = $1 AND provider = 'mongodb_atlas'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(checks_written, 0);

    let (read_status, read_body) = get(&router, "/api/connectors/mongodb-atlas", &operator).await;
    assert_eq!(read_status, StatusCode::OK, "{read_body}");
    assert_eq!(read_body["running"], false);

    // 2. Mid-flight `/connect` during `/verify` bumps `claim_fence`: the stale verify response
    // must neither overwrite `target_name` nor emit a stale Verified health transition.
    let (verify_entered, verify_release) = fake.gate_path(&format!("/api/atlas/v2/orgs/{ORG_ID}"));
    let verify_task = tokio::spawn({
        let router = router.clone();
        let operator = operator.clone();
        async move {
            post(
                &router,
                "/api/connectors/mongodb-atlas/verify",
                Some(&operator),
                json!({}),
            )
            .await
        }
    });
    verify_entered.notified().await;

    let (reconn2_status, reconn2_body) = post(
        &router,
        "/api/connectors/mongodb-atlas/connect",
        Some(&operator),
        json!({
            "orgId": ORG_ID,
            "clientId": CLIENT_ID,
            "parameters": compliant_parameters()
        }),
    )
    .await;
    assert_eq!(reconn2_status, StatusCode::OK, "{reconn2_body}");

    fake.set_ok(
        &format!("/api/atlas/v2/orgs/{ORG_ID}"),
        json!({ "id": ORG_ID, "name": "Stale Org Name" }),
    );
    verify_release.notify_one();

    let (v_status, v_body) = verify_task.await.unwrap();
    assert_eq!(v_status, StatusCode::OK, "{v_body}");
    let stored_name: String = sqlx::query_scalar(
        "SELECT target_name FROM mongodb_atlas_connections WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(stored_name, ORG_NAME);
    let latest_health: String = sqlx::query_scalar(
        "SELECT state FROM connector_health_events
         WHERE workspace_id = $1 AND provider = 'mongodb_atlas'
         ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(latest_health, "verified");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn mongodb_atlas_claim_due_returns_none_while_restored_installation_is_paused() {
    let base_url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run(
        ScratchDatabase::migrated(&base_url, &open_compliance_migrations::MIGRATOR),
        "oc_mongo_pause",
        |pool| async move {
            let fake = FakeMongodbAtlas::start().await;
            let workspace = unique_workspace("ws-atlas-pause");
            let (router, _dir, config, _) = router_with_atlas(&pool, &workspace, &fake);
            let operator = sign_in(&pool, &router, &workspace, "op-pause", Role::Operator).await;

            let (status, body) = post(
                &router,
                "/api/connectors/mongodb-atlas/connect",
                Some(&operator),
                json!({
                    "orgId": ORG_ID,
                    "clientId": CLIENT_ID,
                    "parameters": compliant_parameters()
                }),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");

            let (sched_status, sched_body) = post(
                &router,
                "/api/connectors/mongodb-atlas/schedule",
                Some(&operator),
                json!({"intervalHours": 24, "enabled": true}),
            )
            .await;
            assert_eq!(sched_status, StatusCode::OK, "{sched_body}");

            let past_due = Utc::now() - Duration::hours(2);
            sqlx::query(
                "UPDATE mongodb_atlas_check_schedules
             SET next_due_at = $2, lease_until = NULL
             WHERE workspace_id = $1",
            )
            .bind(&workspace)
            .bind(past_due)
            .execute(&pool)
            .await
            .unwrap();

            // Pause collection by marking the isolated installation as freshly restored from backup.
            let backup_taken_at = Utc::now() - Duration::hours(1);
            let backup_digest = "a".repeat(64);
            {
                let mut tx = pool.begin().await.unwrap();
                installation_identity::mark_restored(
                    &mut tx,
                    backup_taken_at,
                    Some(&backup_digest),
                )
                .await
                .unwrap();
                tx.commit().await.unwrap();
            }
            let reconciled = installation_identity::reconcile_on_startup(&pool, ORIGIN)
                .await
                .unwrap();
            assert_eq!(reconciled.mode, InstallationMode::Unconfirmed);
            assert!(reconciled.collection_paused);

            let hits_before = fake.hits("/api/oauth/token");
            assert_eq!(claim_due(&pool, &workspace).await.unwrap(), None);
            assert!(!run_due_once(&pool, &config).await.unwrap());
            assert_eq!(fake.hits("/api/oauth/token"), hits_before);

            let (stored_due, stored_lease): (DateTime<Utc>, Option<DateTime<Utc>>) =
                sqlx::query_as(
                    "SELECT next_due_at, lease_until
             FROM mongodb_atlas_check_schedules
             WHERE workspace_id = $1",
                )
                .bind(&workspace)
                .fetch_one(&pool)
                .await
                .unwrap();
            assert_eq!(stored_due.timestamp(), past_due.timestamp());
            assert_eq!(stored_lease, None);

            let (run_status, run_body) = post(
                &router,
                "/api/connectors/mongodb-atlas/runs",
                Some(&operator),
                json!({}),
            )
            .await;
            assert_eq!(run_status, StatusCode::CONFLICT, "{run_body}");
            assert_eq!(run_body["error"], "collection_paused");
            assert_eq!(fake.hits("/api/oauth/token"), hits_before);

            // Confirming production resumes scheduled claiming and runs cleanly.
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
            assert!(run_due_once(&pool, &config).await.unwrap());
            let (trigger, complete): (String, bool) = sqlx::query_as(
                "SELECT trigger, complete FROM mongodb_atlas_runs
             WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
            )
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
            assert_eq!(trigger, "scheduled");
            assert!(complete);
        },
    )
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn mongodb_atlas_concurrent_connect_disconnect_verify_and_run_do_not_deadlock() {
    let pool = database().await;
    let fake = FakeMongodbAtlas::start().await;
    let workspace = unique_workspace("ws-atlas-locks");
    let (router, _dir, _, _) = router_with_atlas(&pool, &workspace, &fake);
    let operator = sign_in(&pool, &router, &workspace, "op-locks", Role::Operator).await;

    let disconnect_paths = [
        "/api/connectors/inventory/mongodb_atlas/disconnect",
        "/api/connectors/mongodb-atlas/disconnect",
        "/api/connectors/inventory/mongodb_atlas/disconnect",
        "/api/connectors/mongodb-atlas/disconnect",
        "/api/connectors/inventory/mongodb_atlas/disconnect",
        "/api/connectors/mongodb-atlas/disconnect",
        "/api/connectors/inventory/mongodb_atlas/disconnect",
        "/api/connectors/mongodb-atlas/disconnect",
    ];
    for (round, disconnect_path) in disconnect_paths.into_iter().enumerate() {
        let (conn_status, conn_body) = post(
            &router,
            "/api/connectors/mongodb-atlas/connect",
            Some(&operator),
            json!({
                "orgId": ORG_ID,
                "clientId": CLIENT_ID,
                "parameters": compliant_parameters()
            }),
        )
        .await;
        assert_eq!(conn_status, StatusCode::OK, "round {round}: {conn_body}");

        let (run_res, verify_res, connect_res, disconnect_res) = tokio::join!(
            post(
                &router,
                "/api/connectors/mongodb-atlas/runs",
                Some(&operator),
                json!({}),
            ),
            post(
                &router,
                "/api/connectors/mongodb-atlas/verify",
                Some(&operator),
                json!({}),
            ),
            post(
                &router,
                "/api/connectors/mongodb-atlas/connect",
                Some(&operator),
                json!({
                    "orgId": ORG_ID,
                    "clientId": CLIENT_ID,
                    "parameters": compliant_parameters()
                }),
            ),
            post(&router, disconnect_path, Some(&operator), json!({})),
        );

        for (label, (status, body)) in [
            ("runs", run_res),
            ("verify", verify_res),
            ("connect", connect_res),
            ("disconnect", disconnect_res),
        ] {
            assert!(
                matches!(
                    status,
                    StatusCode::OK | StatusCode::NOT_FOUND | StatusCode::CONFLICT
                ),
                "round {round} {label} returned unexpected {status}: {body}"
            );
        }
    }

    // Reconnect and verify a clean post-race manual run succeeds with no stuck lease.
    let (status, body) = post(
        &router,
        "/api/connectors/mongodb-atlas/connect",
        Some(&operator),
        json!({
            "orgId": ORG_ID,
            "clientId": CLIENT_ID,
            "parameters": compliant_parameters()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (run_status, run_body) = post(
        &router,
        "/api/connectors/mongodb-atlas/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(run_status, StatusCode::OK, "{run_body}");
}
