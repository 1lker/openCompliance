//! Router-driven tests of AI assistant access and the MCP server.

use axum::{
    Router,
    http::{Method, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;

use crate::{
    access::{self, Role},
    api_tokens::tests::{Answer, Credentials, app, database, send},
    capabilities::Preset,
};

const ACCESS: &str = "/api/ai-assistant";
const TOKENS: &str = "/api/ai-assistant/tokens";
const MCP: &str = "/api/v1/mcp";

async fn sign_in(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
    presets: &[Preset],
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(member)
    .bind(presets)
    .execute(pool)
    .await
    .unwrap();
    let answer = send(
        app,
        Method::POST,
        "/api/session",
        Credentials::None,
        Some(json!({ "code": code })),
    )
    .await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT, "{}", answer.text);
    answer.headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

async fn turn(app: &Router, cookie: &str, enabled: bool) -> Answer {
    send(
        app,
        Method::PUT,
        ACCESS,
        Credentials::Session(cookie),
        Some(json!({ "enabled": enabled })),
    )
    .await
}

async fn create_token(app: &Router, cookie: &str, request_id: &str) -> Answer {
    create_token_allowing(app, cookie, request_id, None).await
}

/// Creates an AI assistant token, sending `allowChanges` when it is given.
async fn create_token_allowing(
    app: &Router,
    cookie: &str,
    request_id: &str,
    allow_changes: Option<bool>,
) -> Answer {
    let read = send(app, Method::GET, ACCESS, Credentials::Session(cookie), None).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.text);
    let mut body = json!({
        "requestId": request_id,
        "name": "Claude Desktop",
        "expiresOn": read.body["expiry"]["defaultExpiresOn"],
    });
    if let Some(allow_changes) = allow_changes {
        body["allowChanges"] = json!(allow_changes);
    }
    send(
        app,
        Method::POST,
        TOKENS,
        Credentials::Session(cookie),
        Some(body),
    )
    .await
}

async fn token(app: &Router, cookie: &str, request_id: &str) -> (String, String) {
    let created = create_token(app, cookie, request_id).await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.text);
    assert_eq!(created.body["token"]["scopes"], json!(["ai_assistant"]));
    assert_eq!(created.body["token"]["allowsChanges"], false);
    (
        created.body["token"]["id"].as_str().unwrap().to_owned(),
        created.body["value"].as_str().unwrap().to_owned(),
    )
}

async fn rpc(app: &Router, value: &str, id: i64, method: &str, params: Value) -> Answer {
    send(
        app,
        Method::POST,
        MCP,
        Credentials::Token(value),
        Some(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})),
    )
    .await
}

/// Calls a tool; whether it answered with an error, and its text.
async fn call(app: &Router, value: &str, tool: &str, arguments: Value) -> (bool, String) {
    let answer = rpc(
        app,
        value,
        7,
        "tools/call",
        json!({"name": tool, "arguments": arguments}),
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    let result = &answer.body["result"];
    (
        result["isError"].as_bool().unwrap(),
        result["content"][0]["text"].as_str().unwrap().to_owned(),
    )
}

async fn reads_recorded(pool: &PgPool, workspace: &str) -> Vec<(String, String)> {
    sqlx::query_as(
        "SELECT member_id, ai_assistant_tool FROM access_events
         WHERE workspace_id = $1 AND kind = 'ai_assistant_read' ORDER BY id",
    )
    .bind(workspace)
    .fetch_all(pool)
    .await
    .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_mcp_server_refuses_every_call_while_it_is_off() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let admin = sign_in(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[Preset::Administrator, Preset::ComplianceManager],
    )
    .await;
    let manager = sign_in(
        &pool,
        &app,
        &workspace,
        "manager",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;

    // It starts off, and no token can be made while it is.
    let read = send(
        &app,
        Method::GET,
        ACCESS,
        Credentials::Session(&manager),
        None,
    )
    .await;
    assert_eq!(read.body["enabled"], false);
    assert_eq!(read.body["serverPath"], MCP);
    let refused = create_token(&app, &manager, "while-off").await;
    assert_eq!(refused.status, StatusCode::CONFLICT);
    assert_eq!(refused.error(), "ai_assistant_access_off");

    // Only an administrator turns it on.
    assert_eq!(
        turn(&app, &manager, true).await.status,
        StatusCode::FORBIDDEN
    );
    let on = turn(&app, &admin, true).await;
    assert_eq!(on.status, StatusCode::OK, "{}", on.text);
    assert_eq!(on.body["enabled"], true);
    assert_eq!(on.body["changedBy"]["id"], "admin");
    let (_, value) = token(&app, &manager, "first").await;
    let initialized = rpc(
        &app,
        &value,
        1,
        "initialize",
        json!({"protocolVersion": "2025-06-18"}),
    )
    .await;
    assert_eq!(initialized.status, StatusCode::OK, "{}", initialized.text);
    assert_eq!(initialized.body["result"]["protocolVersion"], "2025-06-18");

    // Off again, every call is refused, the protocol's and the tools' alike.
    assert_eq!(turn(&app, &admin, false).await.status, StatusCode::OK);
    for method in ["initialize", "tools/list", "tools/call", "ping"] {
        let answer = rpc(&app, &value, 2, method, json!({"name": "list_controls"})).await;
        assert_eq!(
            answer.status,
            StatusCode::FORBIDDEN,
            "{method}: {}",
            answer.text
        );
        assert_eq!(answer.error(), "ai_assistant_access_off");
    }
    assert!(reads_recorded(&pool, &workspace).await.is_empty());

    // Turning it on and off is recorded once per change.
    turn(&app, &admin, false).await;
    let changes: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind IN ('ai_assistant_access_on', 'ai_assistant_access_off')",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(changes, 2);
}

mod changes;
mod oauth;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_active_token_stays_listed_so_it_can_be_revoked() {
    use crate::ai_assistant::MAX_ACTIVE_TOKENS;
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let admin = sign_in(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[Preset::Administrator, Preset::ComplianceManager],
    )
    .await;
    assert_eq!(turn(&app, &admin, true).await.status, StatusCode::OK);

    // Many revoked tokens, newer than the first active one.
    let (oldest, _) = token(&app, &admin, "oldest-active").await;
    for index in 0..60 {
        let (id, _) = token(&app, &admin, &format!("revoked-{index}")).await;
        let revoked = send(
            &app,
            Method::POST,
            &format!("{TOKENS}/{id}/revoke"),
            Credentials::Session(&admin),
            None,
        )
        .await;
        assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.text);
    }
    let read = send(
        &app,
        Method::GET,
        ACCESS,
        Credentials::Session(&admin),
        None,
    )
    .await;
    let listed = read.body["tokens"].as_array().unwrap();
    assert_eq!(listed.len(), 50);
    assert_eq!(
        listed[0]["id"],
        json!(oldest),
        "the active token is listed first"
    );

    // A member holds at most MAX_ACTIVE_TOKENS active tokens at once.
    for index in 1..MAX_ACTIVE_TOKENS {
        token(&app, &admin, &format!("active-{index}")).await;
    }
    let refused = create_token(&app, &admin, "one-too-many").await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.text);
    assert_eq!(refused.body["error"], json!("ai_assistant_token_limit"));
    // Repeating a request that already made a token still answers it.
    assert_eq!(
        create_token(&app, &admin, "active-1").await.status,
        StatusCode::OK
    );
    // Revoking one makes room again.
    let revoked = send(
        &app,
        Method::POST,
        &format!("{TOKENS}/{oldest}/revoke"),
        Credentials::Session(&admin),
        None,
    )
    .await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.text);
    token(&app, &admin, "after-revoke").await;
}

/// A control the member owns, and an evidence item on it that nothing has provided yet.
async fn control_with_missing_evidence(
    app: &Router,
    cookie: &str,
    workspace: &str,
    member: &str,
) -> String {
    let binding =
        |request: &str| json!({"workspaceId": workspace, "memberId": member, "requestId": request});
    let mut control = binding("evidence-control");
    control["title"] = json!("Quarterly access review");
    control["objective"] = json!("Access to production is reviewed every quarter.");
    control["scope"] = json!("Production");
    control["ownerMemberId"] = json!(member);
    control["applicability"] = json!("applicable");
    control["nextReviewOn"] = json!(chrono::Utc::now().date_naive() + chrono::Days::new(90));
    let created = send(
        app,
        Method::POST,
        "/api/controls",
        Credentials::Session(cookie),
        Some(control),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let control = created.body["control"]["id"].as_str().unwrap().to_owned();

    let mut item = binding("evidence-item");
    item["name"] = json!("Access review export");
    item["description"] = json!("The reviewed list of accounts with production access.");
    item["type"] = json!("record");
    item["cadence"] = json!("periodic");
    item["interval"] = json!("quarterly");
    item["providingRole"] = json!("Engineering");
    item["need"] = json!("required");
    item["requiredWhen"] = Value::Null;
    item["rule"] = Value::Null;
    let added = send(
        app,
        Method::POST,
        &format!("/api/controls/{control}/evidence-items"),
        Credentials::Session(cookie),
        Some(item),
    )
    .await;
    assert_eq!(added.status, StatusCode::CREATED, "{}", added.text);
    control
}
