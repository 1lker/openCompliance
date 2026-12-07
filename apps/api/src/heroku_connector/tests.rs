//! End-to-end router tests for the Heroku connector through the real `crate::app` router,
//! PostgreSQL, and `FakeHeroku`. No test calls Heroku.

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    Config,
    rules::{RULES, Receipt},
    test_support::{FakeHeroku, Page, TOKEN, northwind_parameters},
};
use crate::{
    access::Role,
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

fn router_with_heroku(pool: &PgPool, workspace: &str, fake: &FakeHeroku) -> Router {
    let config = Config::fixture(workspace, fake.origin.clone(), None);
    app(pool, None).layer(Extension(config))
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
    let workspace = unique_workspace("ws-heroku-auth");
    let router = router_with_heroku(&pool, &workspace, &fake);

    // Unauthenticated -> 401
    let (status, _) = post(
        &router,
        "/api/connectors/heroku/connect",
        None,
        json!({"token": TOKEN}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // Reviewer and ControlOwner -> 403 role_not_allowed
    for role in [Role::Reviewer, Role::Tester, Role::Participant] {
        let cookie = sign_in(&pool, &router, &workspace, &format!("u-{role:?}"), role).await;
        let (get_status, get_body) = get(&router, "/api/connectors/heroku", &cookie).await;
        assert_eq!(get_status, StatusCode::FORBIDDEN, "{get_body}");
        assert_eq!(get_body["error"], "role_not_allowed");

        let (post_status, post_body) = post(
            &router,
            "/api/connectors/heroku/connect",
            Some(&cookie),
            json!({"token": TOKEN}),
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
        json!({"token": TOKEN}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn heroku_connect_verify_run_replay_and_disconnect_stop_collection() {
    let pool = database().await;
    let fake = FakeHeroku::start_northwind().await;
    let workspace = unique_workspace("ws-heroku-flow");
    let router = router_with_heroku(&pool, &workspace, &fake);
    let operator = sign_in(&pool, &router, &workspace, "op-heroku", Role::Operator).await;

    // 1. Connect with read-only token + parameters
    let (status, connected) = post(
        &router,
        "/api/connectors/heroku/connect",
        Some(&operator),
        json!({
            "token": TOKEN,
            "parameters": northwind_parameters()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connected}");
    assert!(
        !connected.to_string().contains(TOKEN),
        "raw token leaked in connect response"
    );

    // Verify token is sealed at rest (raw bytes absent from DB)
    let sealed: Vec<u8> =
        sqlx::query_scalar("SELECT sealed_token FROM heroku_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!sealed.windows(TOKEN.len()).any(|w| w == TOKEN.as_bytes()));

    // 2. Verify connection
    let (status, verified) = post(
        &router,
        "/api/connectors/heroku/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{verified}");
    assert!(!verified.to_string().contains(TOKEN));

    // 3. Configure schedule (reject invalid interval, accept valid)
    let (bad_sched, _) = post(
        &router,
        "/api/connectors/heroku/schedule",
        Some(&operator),
        json!({"intervalHours": 0, "enabled": true}),
    )
    .await;
    assert_eq!(bad_sched, StatusCode::BAD_REQUEST);

    let (ok_sched, sched_body) = post(
        &router,
        "/api/connectors/heroku/schedule",
        Some(&operator),
        json!({"intervalHours": 24, "enabled": true}),
    )
    .await;
    assert_eq!(ok_sched, StatusCode::OK, "{sched_body}");

    // 4. Run now -> records all 28 checks with offline-replayable receipts and zero secret leakage
    let (run_status, run_body) = post(
        &router,
        "/api/connectors/heroku/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert!(run_status.is_success(), "{run_status}: {run_body}");
    assert!(!run_body.to_string().contains(TOKEN));

    let records: Vec<(String, String, Value)> = sqlx::query_as(
        "SELECT r.rule_id, c.status::text, r.record
         FROM connector_check_records r
         JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
         WHERE r.workspace_id = $1 AND r.provider = 'heroku'",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        records.len(),
        RULES.len(),
        "expected all 28 Heroku rules recorded"
    );
    let receipt_json: Value = sqlx::query_scalar(
        "SELECT receipt FROM heroku_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        !receipt_json.to_string().contains(TOKEN),
        "raw token leaked in heroku_runs receipt"
    );
    let receipt: Receipt = serde_json::from_value(receipt_json).expect("decode Heroku receipt");
    let replayed = receipt.replay();
    for (rule_id, status_str, record_json) in &records {
        assert!(
            !record_json.to_string().contains(TOKEN),
            "raw token leaked in record for {rule_id}"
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
    }

    // 5. Missing permission (403 on Enterprise audit archives) -> InsufficientEvidence naming permission
    fake.set(
        "/enterprise-accounts/ent-nw-1/archives",
        vec![Page::status(
            StatusCode::FORBIDDEN,
            "forbidden",
            "Requires Enterprise manage permission",
        )],
    );
    let (run2_status, _) = post(
        &router,
        "/api/connectors/heroku/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert!(run2_status.is_success());
    let (audit_status, audit_reasons): (String, Vec<String>) = sqlx::query_as(
        "SELECT c.status::text, r.coverage_reasons
         FROM connector_check_records r
         JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
         WHERE r.workspace_id = $1 AND r.rule_id = 'heroku-enterprise-audit-archives-retained'
         ORDER BY c.checked_at DESC, r.check_id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(audit_status, "insufficient_evidence");
    assert!(
        audit_reasons.iter().any(|r| r == "missing_permission"),
        "{audit_reasons:?}"
    );

    // 6. Inventory disconnect stops collection immediately without extra upstream hits
    let hits_before = fake.hits("/account");
    let (inv_disc, inv_body) = post(
        &router,
        "/api/connectors/inventory/heroku/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(inv_disc, StatusCode::OK, "{inv_body}");

    let (refused_run, refused_body) = post(
        &router,
        "/api/connectors/heroku/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(refused_run, StatusCode::CONFLICT, "{refused_body}");
    let (refused_verify, _) = post(
        &router,
        "/api/connectors/heroku/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(refused_verify, StatusCode::CONFLICT);
    assert_eq!(
        fake.hits("/account"),
        hits_before,
        "disconnected connector must not call Heroku"
    );

    // 7. Connector disconnect removes sealed secret while keeping recorded checks readable
    let (disc_status, disc_body) = post(
        &router,
        "/api/connectors/heroku/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(disc_status, StatusCode::OK, "{disc_body}");
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM heroku_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0);

    let checks_kept: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_check_records WHERE workspace_id = $1 AND provider = 'heroku'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(checks_kept >= RULES.len() as i64);
}
