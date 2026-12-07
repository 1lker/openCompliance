//! End-to-end router tests for the MongoDB Atlas connector through the real `crate::app` router,
//! PostgreSQL, and `FakeMongodbAtlas`. No test calls MongoDB Atlas.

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
    test_support::{
        ACCESS_TOKEN, CLIENT_ID, CLIENT_SECRET, FakeMongodbAtlas, GROUP_ID, ORG_ID, Page,
        compliant_parameters,
    },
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

fn router_with_atlas(pool: &PgPool, workspace: &str, fake: &FakeMongodbAtlas) -> Router {
    let config = Config::fixture(
        workspace,
        fake.origin.clone(),
        Some(ORG_ID),
        Some(CLIENT_ID),
        None,
    );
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
async fn mongodb_atlas_routes_refuse_unauthenticated_and_non_operator_roles() {
    let pool = database().await;
    let fake = FakeMongodbAtlas::start().await;
    let workspace = unique_workspace("ws-atlas-auth");
    let router = router_with_atlas(&pool, &workspace, &fake);

    let (status, _) = post(
        &router,
        "/api/connectors/mongodb-atlas/connect",
        None,
        json!({"orgId": ORG_ID, "clientId": CLIENT_ID, "clientSecret": CLIENT_SECRET}),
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
            json!({"orgId": ORG_ID, "clientId": CLIENT_ID, "clientSecret": CLIENT_SECRET}),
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
        json!({"orgId": ORG_ID, "clientId": CLIENT_ID, "clientSecret": CLIENT_SECRET}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn mongodb_atlas_connect_verify_run_replay_and_disconnect_stop_collection() {
    let pool = database().await;
    let fake = FakeMongodbAtlas::start().await;
    let workspace = unique_workspace("ws-atlas-flow");
    let router = router_with_atlas(&pool, &workspace, &fake);
    let operator = sign_in(&pool, &router, &workspace, "op-atlas", Role::Operator).await;

    // 1. Connect with OAuth 2.0 Service Account credentials
    let (status, connected) = post(
        &router,
        "/api/connectors/mongodb-atlas/connect",
        Some(&operator),
        json!({
            "orgId": ORG_ID,
            "clientId": CLIENT_ID,
            "clientSecret": CLIENT_SECRET,
            "parameters": compliant_parameters()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connected}");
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

    // 2. Verify & schedule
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

    let (s_status, s_body) = post(
        &router,
        "/api/connectors/mongodb-atlas/schedule",
        Some(&operator),
        json!({"intervalHours": 24, "enabled": true}),
    )
    .await;
    assert_eq!(s_status, StatusCode::OK, "{s_body}");

    // 3. Run now -> records all 25 checks, offline replay matches, zero secret leakage
    let (run_status, run_body) = post(
        &router,
        "/api/connectors/mongodb-atlas/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert!(run_status.is_success(), "{run_status}: {run_body}");

    let records: Vec<(String, String, Value)> = sqlx::query_as(
        "SELECT r.rule_id, c.status::text, r.record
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
    for (rule_id, status_str, record_json) in &records {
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
    }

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

    // 5. Inventory disconnect stops collection immediately
    let hits_before = fake.hits("/api/oauth/token");
    let (inv_disc, _) = post(
        &router,
        "/api/connectors/inventory/mongodb_atlas/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(inv_disc, StatusCode::OK);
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

    // 6. Connector disconnect removes sealed secret while keeping recorded checks
    let (disc, _) = post(
        &router,
        "/api/connectors/mongodb-atlas/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(disc, StatusCode::OK);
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
