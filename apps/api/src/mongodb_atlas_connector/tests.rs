//! End-to-end router tests for the MongoDB Atlas connector through the real `crate::app` router,
//! PostgreSQL, and `FakeMongodbAtlas`. No test calls MongoDB Atlas.

use std::sync::Arc;

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config,
    rules::{RULES, Receipt},
    test_support::{
        ACCESS_TOKEN, CLIENT_ID, CLIENT_SECRET, FakeMongodbAtlas, GROUP_ID, ORG_ID, Page,
        claim_due, compliant_parameters, run_due_once,
    },
};
use crate::{
    access::Role,
    connector_contract::portable,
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
async fn mongodb_atlas_connect_verify_run_replay_and_disconnect_stop_collection() {
    let pool = database().await;
    let fake = FakeMongodbAtlas::start().await;
    let workspace = unique_workspace("ws-atlas-flow");
    let (router, _dir, _, _) = router_with_atlas(&pool, &workspace, &fake);
    let operator = sign_in(&pool, &router, &workspace, "op-atlas", Role::Operator).await;

    // 1. Connect using server-side secret file (no raw clientSecret in request body).
    let (status, connected) = post(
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
    assert_eq!(status, StatusCode::OK, "{connected}");
    assert_eq!(connected["hasSecretFile"], true);
    assert!(!connected.to_string().contains(CLIENT_SECRET));
    assert!(!connected.to_string().contains(ACCESS_TOKEN));

    let sealed: Vec<u8> = sqlx::query_scalar(
        "SELECT sealed_client_secret FROM mongodb_atlas_connections WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        !sealed
            .windows(CLIENT_SECRET.len())
            .any(|w| w == CLIENT_SECRET.as_bytes())
    );

    // Inventory read reports file secretReference and connected state.
    let (inv_status, inv_body) = get(&router, "/api/connectors/inventory", &operator).await;
    assert_eq!(inv_status, StatusCode::OK, "{inv_body}");
    let atlas_inv = inv_body["connectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["provider"] == "mongodb_atlas")
        .cloned()
        .expect("mongodb_atlas in inventory");
    assert_eq!(atlas_inv["collection"], "connected");
    assert_eq!(atlas_inv["secretReference"]["source"], "file");

    // 2. Verify twice -> health::record_change (319-47) deduplicates consecutive Verified rows.
    let (v_status, v_body) = post(
        &router,
        "/api/connectors/mongodb-atlas/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(v_status, StatusCode::OK, "{v_body}");
    assert!(!v_body.to_string().contains(CLIENT_SECRET));
    assert!(!v_body.to_string().contains(ACCESS_TOKEN));
    let health_count_after_first: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_health_events
         WHERE workspace_id = $1 AND provider = 'mongodb_atlas'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let (v2_status, _) = post(
        &router,
        "/api/connectors/mongodb-atlas/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(v2_status, StatusCode::OK);
    let health_count_after_second: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_health_events
         WHERE workspace_id = $1 AND provider = 'mongodb_atlas'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        health_count_after_first, health_count_after_second,
        "health::record_change must not emit duplicate consecutive verified rows"
    );

    let (s_status, s_body) = post(
        &router,
        "/api/connectors/mongodb-atlas/schedule",
        Some(&operator),
        json!({"intervalHours": 24, "enabled": true}),
    )
    .await;
    assert_eq!(s_status, StatusCode::OK, "{s_body}");

    // 3. Run now -> records all 25 checks, offline replay + portable bundle verify, zero leakage.
    let (run_status, run_body) = post(
        &router,
        "/api/connectors/mongodb-atlas/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert!(run_status.is_success(), "{run_status}: {run_body}");

    let records: Vec<(String, String, String, Value)> = sqlx::query_as(
        "SELECT r.check_id, r.rule_id, c.status::text, r.record
         FROM connector_check_records r
         JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
         WHERE r.workspace_id = $1 AND r.provider = 'mongodb_atlas'",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        records.len(),
        RULES.len(),
        "expected all 25 MongoDB Atlas rules recorded"
    );
    let receipt_json: Value = sqlx::query_scalar(
        "SELECT receipt FROM mongodb_atlas_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!receipt_json.to_string().contains(CLIENT_SECRET));
    assert!(!receipt_json.to_string().contains(ACCESS_TOKEN));
    let receipt: Receipt =
        serde_json::from_value(receipt_json).expect("decode MongoDB Atlas receipt");
    let replayed = receipt.replay();
    for (check_id, rule_id, status_str, record_json) in &records {
        let s = record_json.to_string();
        assert!(
            !s.contains(CLIENT_SECRET),
            "client_secret leaked in {rule_id}"
        );
        assert!(
            !s.contains(ACCESS_TOKEN),
            "bearer token leaked in {rule_id}"
        );
        let assessment = replayed
            .assessments
            .iter()
            .find(|a| a.rule_id == *rule_id)
            .unwrap_or_else(|| panic!("missing replayed assessment for {rule_id}"));
        assert_eq!(
            serde_json::to_value(assessment.outcome).unwrap(),
            json!(status_str),
            "offline replay mismatch for {rule_id}"
        );

        // Verify stored record as a portable Bundle AND verify tamper rejection (319-42).
        let bundle = portable::Bundle {
            format: portable::FORMAT.to_owned(),
            workspace_id: workspace.clone(),
            check_id: check_id.clone(),
            record: record_json.clone(),
        };
        assert!(
            bundle.replay(RULES.iter().copied()).is_ok(),
            "stored record failed portable replay for {rule_id}"
        );
    }
    let (sample_check_id, _, _, sample_record) = &records[0];
    let mut tampered = sample_record.clone();
    tampered["outcome"] = json!("not_applicable");
    let bad_bundle = portable::Bundle {
        format: portable::FORMAT.to_owned(),
        workspace_id: workspace.clone(),
        check_id: sample_check_id.clone(),
        record: tampered,
    };
    assert!(bad_bundle.replay(RULES.iter().copied()).is_err());

    // 4. Missing permission (403 on database users) -> InsufficientEvidence with missing_permission
    fake.set(
        &format!("/api/atlas/v2/groups/{GROUP_ID}/databaseUsers"),
        vec![Page::forbidden("Requires Project Read Only")],
    );
    let (run2_status, _) = post(
        &router,
        "/api/connectors/mongodb-atlas/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert!(run2_status.is_success());
    let (dbu_status, dbu_reasons): (String, Vec<String>) = sqlx::query_as(
        "SELECT c.status::text, r.coverage_reasons
         FROM connector_check_records r
         JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
         WHERE r.workspace_id = $1 AND r.rule_id = 'mongodb-atlas-database-users-least-privilege'
         ORDER BY c.checked_at DESC, r.check_id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(dbu_status, "insufficient_evidence");
    assert!(
        dbu_reasons.iter().any(|r| r == "missing_permission"),
        "{dbu_reasons:?}"
    );

    // 5. Inventory disconnect (319-18) removes sealed secret, disables schedule, keeps checks,
    // and stops runs/verify immediately.
    let hits_before = fake.hits("/api/oauth/token");
    let (inv_disc, _) = post(
        &router,
        "/api/connectors/inventory/mongodb_atlas/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(inv_disc, StatusCode::OK);
    let remaining_after_inv: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mongodb_atlas_connections WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(remaining_after_inv, 0);
    let (refused, _) = post(
        &router,
        "/api/connectors/mongodb-atlas/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(refused, StatusCode::CONFLICT);
    let (refused_verify, _) = post(
        &router,
        "/api/connectors/mongodb-atlas/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(refused_verify, StatusCode::CONFLICT);
    assert_eq!(fake.hits("/api/oauth/token"), hits_before);

    // 6. Reconnect and verify the provider-specific disconnect endpoint also removes sealed secret,
    // marks inventory disconnected, and keeps recorded checks.
    let (reconn, _) = post(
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
    assert_eq!(reconn, StatusCode::OK);

    let (disc, disc_body) = post(
        &router,
        "/api/connectors/mongodb-atlas/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(disc, StatusCode::OK, "{disc_body}");
    assert_eq!(disc_body["disconnected"], true);
    assert!(disc_body["connection"].is_null());
    let remaining: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mongodb_atlas_connections WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(remaining, 0);
    let checks_kept: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_check_records WHERE workspace_id = $1 AND provider = 'mongodb_atlas'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(checks_kept >= RULES.len() as i64);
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
