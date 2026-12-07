//! End-to-end router tests for the DigitalOcean connector through the real `crate::app` router,
//! PostgreSQL, and `FakeDigitalocean`. No test calls DigitalOcean.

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
        CANARY_APP_ENV_VALUE, CANARY_DB_PASSWORD, FakeDigitalocean, Page, TOKEN, full_parameters,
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

fn router_with_digitalocean(pool: &PgPool, workspace: &str, fake: &FakeDigitalocean) -> Router {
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
async fn digitalocean_routes_refuse_unauthenticated_and_non_operator_roles() {
    let pool = database().await;
    let fake = FakeDigitalocean::start().await;
    let workspace = unique_workspace("ws-do-auth");
    let router = router_with_digitalocean(&pool, &workspace, &fake);

    let (status, _) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        None,
        json!({"token": TOKEN}),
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
            json!({"token": TOKEN}),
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
        json!({"token": TOKEN}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn digitalocean_connect_verify_run_replay_and_disconnect_stop_collection() {
    let pool = database().await;
    let fake = FakeDigitalocean::start().await;
    let workspace = unique_workspace("ws-do-flow");
    let router = router_with_digitalocean(&pool, &workspace, &fake);
    let operator = sign_in(&pool, &router, &workspace, "op-do", Role::Operator).await;

    // 1. Connect with read-only PAT
    let (status, connected) = post(
        &router,
        "/api/connectors/digitalocean/connect",
        Some(&operator),
        json!({
            "token": TOKEN,
            "plan": "standard",
            "parameters": full_parameters()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connected}");
    assert!(!connected.to_string().contains(TOKEN));

    let sealed: Vec<u8> = sqlx::query_scalar(
        "SELECT sealed_token FROM digitalocean_connections WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!sealed.windows(TOKEN.len()).any(|w| w == TOKEN.as_bytes()));

    // 2. Verify & schedule
    let (v_status, v_body) = post(
        &router,
        "/api/connectors/digitalocean/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(v_status, StatusCode::OK, "{v_body}");
    assert!(!v_body.to_string().contains(TOKEN));

    let (s_status, s_body) = post(
        &router,
        "/api/connectors/digitalocean/schedule",
        Some(&operator),
        json!({"intervalHours": 24, "enabled": true}),
    )
    .await;
    assert_eq!(s_status, StatusCode::OK, "{s_body}");

    // 3. Run now -> records all 32 checks, offline replay matches, no secret values persisted
    let (run_status, run_body) = post(
        &router,
        "/api/connectors/digitalocean/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert!(run_status.is_success(), "{run_status}: {run_body}");

    let records: Vec<(String, String, Value)> = sqlx::query_as(
        "SELECT r.rule_id, c.status::text, r.record
         FROM connector_check_records r
         JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
         WHERE r.workspace_id = $1 AND r.provider = 'digitalocean'",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        records.len(),
        RULES.len(),
        "expected all 32 DigitalOcean rules recorded"
    );
    let receipt_json: Value = sqlx::query_scalar(
        "SELECT receipt FROM digitalocean_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let rs = receipt_json.to_string();
    assert!(
        !rs.contains(TOKEN),
        "PAT leaked in digitalocean_runs receipt"
    );
    assert!(
        !rs.contains(CANARY_APP_ENV_VALUE),
        "app env value leaked in receipt"
    );
    assert!(
        !rs.contains(CANARY_DB_PASSWORD),
        "db password leaked in receipt"
    );
    let receipt: Receipt =
        serde_json::from_value(receipt_json).expect("decode DigitalOcean receipt");
    let replayed = receipt.replay();
    for (rule_id, status_str, record_json) in &records {
        let s = record_json.to_string();
        assert!(!s.contains(TOKEN), "PAT leaked in record for {rule_id}");
        assert!(
            !s.contains(CANARY_APP_ENV_VALUE),
            "app env value leaked in {rule_id}"
        );
        assert!(
            !s.contains(CANARY_DB_PASSWORD),
            "db password leaked in {rule_id}"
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

    // 4. Missing scope (403 on firewalls) -> InsufficientEvidence with missing_permission
    fake.set(
        "/v2/firewalls?per_page=200&page=1",
        vec![Page::status(
            StatusCode::FORBIDDEN,
            json!({"id": "forbidden", "message": "missing firewall:read"}),
        )],
    );
    let (run2_status, _) = post(
        &router,
        "/api/connectors/digitalocean/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert!(run2_status.is_success());
    let (fw_status, fw_reasons): (String, Vec<String>) = sqlx::query_as(
        "SELECT c.status::text, r.coverage_reasons
         FROM connector_check_records r
         JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
         WHERE r.workspace_id = $1 AND r.rule_id = 'digitalocean-firewall-no-open-admin-ports'
         ORDER BY c.checked_at DESC, r.check_id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(fw_status, "insufficient_evidence");
    assert!(
        fw_reasons.iter().any(|r| r == "missing_permission"),
        "{fw_reasons:?}"
    );

    // 5. Inventory disconnect stops collection immediately
    let hits_before = fake.hits("/v2/account");
    let (inv_disc, _) = post(
        &router,
        "/api/connectors/inventory/digitalocean/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(inv_disc, StatusCode::OK);
    let (refused, _) = post(
        &router,
        "/api/connectors/digitalocean/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(refused, StatusCode::CONFLICT);
    let (refused_verify, _) = post(
        &router,
        "/api/connectors/digitalocean/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(refused_verify, StatusCode::CONFLICT);
    assert_eq!(fake.hits("/v2/account"), hits_before);

    // 6. Connector disconnect removes sealed token while keeping recorded checks
    let (disc, _) = post(
        &router,
        "/api/connectors/digitalocean/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(disc, StatusCode::OK);
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM digitalocean_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0);
    let checks_kept: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_check_records WHERE workspace_id = $1 AND provider = 'digitalocean'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(checks_kept >= RULES.len() as i64);
}
