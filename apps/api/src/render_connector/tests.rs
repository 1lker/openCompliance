//! End-to-end router tests for the Render connector through the real `crate::app` router,
//! PostgreSQL, and `FakeRender`. No test calls Render.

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
        FakeRender, ORG_AUDIT_TOKEN, ORG_ID, OWNER_ID, Page, WORKSPACE_TOKEN, compliant_parameters,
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

fn router_with_render(pool: &PgPool, workspace: &str, fake: &FakeRender) -> Router {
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
async fn render_routes_refuse_unauthenticated_and_non_operator_roles() {
    let pool = database().await;
    let fake = FakeRender::start().await;
    let workspace = unique_workspace("ws-render-auth");
    let router = router_with_render(&pool, &workspace, &fake);

    let (status, _) = post(
        &router,
        "/api/connectors/render/connect",
        None,
        json!({"token": WORKSPACE_TOKEN}),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    for role in [Role::Reviewer, Role::Tester, Role::Participant] {
        let cookie = sign_in(&pool, &router, &workspace, &format!("u-{role:?}"), role).await;
        let (get_status, get_body) = get(&router, "/api/connectors/render", &cookie).await;
        assert_eq!(get_status, StatusCode::FORBIDDEN, "{get_body}");
        assert_eq!(get_body["error"], "role_not_allowed");

        let (post_status, post_body) = post(
            &router,
            "/api/connectors/render/connect",
            Some(&cookie),
            json!({"token": WORKSPACE_TOKEN}),
        )
        .await;
        assert_eq!(post_status, StatusCode::FORBIDDEN, "{post_body}");
        assert_eq!(post_body["error"], "role_not_allowed");
    }

    let other_ws = unique_workspace("ws-render-other");
    let other_op = sign_in(&pool, &router, &other_ws, "other-op", Role::Operator).await;
    let (status, _) = post(
        &router,
        "/api/connectors/render/connect",
        Some(&other_op),
        json!({"token": WORKSPACE_TOKEN}),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn render_connect_verify_run_replay_and_disconnect_stop_collection() {
    let pool = database().await;
    let fake = FakeRender::start().await;
    let workspace = unique_workspace("ws-render-flow");
    let router = router_with_render(&pool, &workspace, &fake);
    let operator = sign_in(&pool, &router, &workspace, "op-render", Role::Operator).await;

    // 1. Connect with workspace token + optional org audit token
    let (status, connected) = post(
        &router,
        "/api/connectors/render/connect",
        Some(&operator),
        json!({
            "token": WORKSPACE_TOKEN,
            "ownerId": OWNER_ID,
            "orgId": ORG_ID,
            "orgAuditToken": ORG_AUDIT_TOKEN,
            "plan": "enterprise",
            "parameters": compliant_parameters()
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{connected}");
    assert!(!connected.to_string().contains(WORKSPACE_TOKEN));
    assert!(!connected.to_string().contains(ORG_AUDIT_TOKEN));

    // Tokens sealed at rest
    let (sealed_ws, sealed_org): (Vec<u8>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT sealed_token, sealed_org_audit_token FROM render_connections WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(
        !sealed_ws
            .windows(WORKSPACE_TOKEN.len())
            .any(|w| w == WORKSPACE_TOKEN.as_bytes())
    );
    let sealed_org = sealed_org.expect("org audit token should be sealed");
    assert!(
        !sealed_org
            .windows(ORG_AUDIT_TOKEN.len())
            .any(|w| w == ORG_AUDIT_TOKEN.as_bytes())
    );

    // 2. Verify & schedule
    let (v_status, v_body) = post(
        &router,
        "/api/connectors/render/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(v_status, StatusCode::OK, "{v_body}");
    assert!(!v_body.to_string().contains(WORKSPACE_TOKEN));

    let (s_status, s_body) = post(
        &router,
        "/api/connectors/render/schedule",
        Some(&operator),
        json!({"intervalHours": 12, "enabled": true}),
    )
    .await;
    assert_eq!(s_status, StatusCode::OK, "{s_body}");

    // 3. Run now -> records all 29 checks, offline replay matches, and secret endpoints never called
    let (run_status, run_body) = post(
        &router,
        "/api/connectors/render/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert!(run_status.is_success(), "{run_status}: {run_body}");

    for path in fake.called_paths() {
        for forbidden in [
            "/webhooks",
            "/connection-info",
            "/exports",
            "/env-vars",
            "/secret-files",
        ] {
            assert!(
                !path.contains(forbidden),
                "forbidden Render endpoint called: {path}"
            );
        }
    }

    let records: Vec<(String, String, Value)> = sqlx::query_as(
        "SELECT r.rule_id, c.status::text, r.record
         FROM connector_check_records r
         JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
         WHERE r.workspace_id = $1 AND r.provider = 'render'",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        records.len(),
        RULES.len(),
        "expected all 29 Render rules recorded"
    );
    let receipt_json: Value = sqlx::query_scalar(
        "SELECT receipt FROM render_runs WHERE workspace_id = $1 ORDER BY id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(!receipt_json.to_string().contains(WORKSPACE_TOKEN));
    assert!(!receipt_json.to_string().contains(ORG_AUDIT_TOKEN));
    let receipt: Receipt = serde_json::from_value(receipt_json).expect("decode Render receipt");
    let replayed = receipt.replay();
    for (rule_id, status_str, record_json) in &records {
        let s = record_json.to_string();
        assert!(
            !s.contains(WORKSPACE_TOKEN),
            "workspace token leaked in {rule_id}"
        );
        assert!(
            !s.contains(ORG_AUDIT_TOKEN),
            "org audit token leaked in {rule_id}"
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

    // 4. Plan-gated audit log endpoint -> InsufficientEvidence (not Failed)
    fake.set(
        &format!("/v1/owners/{OWNER_ID}/audit-logs"),
        vec![Page::plan_gated(
            "Audit logs require Organization or Enterprise plan",
        )],
    );
    let (run2_status, _) = post(
        &router,
        "/api/connectors/render/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert!(run2_status.is_success());
    let (ws_audit_status, ws_audit_reasons): (String, Vec<String>) = sqlx::query_as(
        "SELECT c.status::text, r.coverage_reasons
         FROM connector_check_records r
         JOIN checks c ON (c.workspace_id, c.id) = (r.workspace_id, r.check_id)
         WHERE r.workspace_id = $1 AND r.rule_id = 'render-workspace-audit-logs-active'
         ORDER BY c.checked_at DESC, r.check_id DESC LIMIT 1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(ws_audit_status, "insufficient_evidence");
    assert!(
        ws_audit_reasons.iter().any(|r| r == "out_of_licence"),
        "{ws_audit_reasons:?}"
    );

    // 5. Inventory disconnect stops collection immediately
    let hits_before = fake.hits("/v1/owners");
    let (inv_disc, _) = post(
        &router,
        "/api/connectors/inventory/render/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(inv_disc, StatusCode::OK);
    let (refused, _) = post(
        &router,
        "/api/connectors/render/runs",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(refused, StatusCode::CONFLICT);
    let (refused_verify, _) = post(
        &router,
        "/api/connectors/render/verify",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(refused_verify, StatusCode::CONFLICT);
    assert_eq!(fake.hits("/v1/owners"), hits_before);

    // 6. Connector disconnect removes sealed tokens while keeping earlier checks
    let (disc, _) = post(
        &router,
        "/api/connectors/render/disconnect",
        Some(&operator),
        json!({}),
    )
    .await;
    assert_eq!(disc, StatusCode::OK);
    let remaining: i64 =
        sqlx::query_scalar("SELECT count(*) FROM render_connections WHERE workspace_id = $1")
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(remaining, 0);
    let checks_kept: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM connector_check_records WHERE workspace_id = $1 AND provider = 'render'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert!(checks_kept >= RULES.len() as i64);
}
