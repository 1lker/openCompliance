//! Sign-in for AI assistants (OAuth 2.1), driven through the router as ChatGPT drives it.

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use tower::ServiceExt;
use url::Url;

use super::{rpc, sign_in, turn};
use crate::{
    access::{self, Role},
    api_tokens::tests::{Answer, Credentials, app, database, send},
    capabilities::Preset,
};

const RESOURCE: &str = "http://127.0.0.1:3000/api/v1/mcp";
const REDIRECT: &str = "https://chatgpt.com/connector_platform_oauth_redirect";
// RFC 7636 appendix B.
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

async fn answer(app: &Router, request: Request<Body>) -> Answer {
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    Answer {
        status,
        headers,
        body: serde_json::from_str(&text).unwrap_or(Value::Null),
        text,
    }
}

async fn get(app: &Router, path: &str) -> Answer {
    answer(app, Request::get(path).body(Body::empty()).unwrap()).await
}

/// A server-to-server call as ChatGPT makes it: no Origin, no cookie.
async fn token_request(app: &Router, form: &[(&str, &str)]) -> Answer {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(form)
        .finish();
    answer(
        app,
        Request::post("/api/oauth/token")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(body))
            .unwrap(),
    )
    .await
}

fn authorization(client: &str, redirect: &str) -> Value {
    json!({
        "client_id": client,
        "redirect_uri": redirect,
        "response_type": "code",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
        "state": "opaque-state",
        "resource": RESOURCE,
        "scope": "read",
    })
}

fn query(request: &Value) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in request.as_object().unwrap() {
        query.append_pair(key, value.as_str().unwrap());
    }
    format!("/api/oauth/authorize?{}", query.finish())
}

fn returned(answer: &Answer) -> Vec<(String, String)> {
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    let url = Url::parse(answer.body["redirectTo"].as_str().unwrap()).unwrap();
    assert_eq!(url.as_str().split('?').next().unwrap(), REDIRECT);
    url.query_pairs().into_owned().collect()
}

fn pair<'a>(pairs: &'a [(String, String)], key: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.as_str())
}

async fn trade(app: &Router, client: &str, code: &str, verifier: &str) -> Answer {
    token_request(
        app,
        &[
            ("grant_type", "authorization_code"),
            ("client_id", client),
            ("code", code),
            ("code_verifier", verifier),
            ("redirect_uri", REDIRECT),
            ("resource", RESOURCE),
        ],
    )
    .await
}

async fn refresh(app: &Router, client: &str, refresh_token: &str) -> Answer {
    token_request(
        app,
        &[
            ("grant_type", "refresh_token"),
            ("client_id", client),
            ("refresh_token", refresh_token),
            ("resource", RESOURCE),
        ],
    )
    .await
}

/// Signs `cookie`'s member in to a client asking for `scope`, allowing changes as `allow_changes`
/// says, and trades the code: the token answer.
async fn connected(
    app: &Router,
    cookie: &str,
    client: &str,
    scope: &str,
    allow_changes: bool,
    records: bool,
    extended: bool,
) -> Answer {
    let mut request = authorization(client, REDIRECT);
    request["scope"] = json!(scope);
    let decided = send(
        app,
        Method::POST,
        "/api/oauth/authorize",
        Credentials::Session(cookie),
        Some(json!({"request": request, "allow": true, "allowChanges": allow_changes, "allowRecordChanges": records, "allowExtendedRecords": extended})),
    )
    .await;
    let code = pair(&returned(&decided), "code").unwrap().to_owned();
    let traded = trade(app, client, &code, VERIFIER).await;
    assert_eq!(traded.status, StatusCode::OK, "{}", traded.text);
    traded
}

async fn lists_tool(app: &Router, access_token: &str, name: &str) -> bool {
    let listed = rpc(app, access_token, 1, "tools/list", json!({})).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text);
    listed.body["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .any(|tool| tool["name"] == name)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_client_changes_the_workspace_only_when_it_asks_and_the_member_allows_it() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let manager = sign_in(
        &pool,
        &app,
        &workspace,
        "manager",
        Role::Operator,
        &[Preset::Administrator, Preset::ComplianceManager],
    )
    .await;
    assert_eq!(turn(&app, &manager, true).await.status, StatusCode::OK);
    let registered = send(
        &app,
        Method::POST,
        "/api/oauth/register",
        Credentials::None,
        Some(json!({"redirect_uris": [REDIRECT], "client_name": "Claude"})),
    )
    .await;
    assert_eq!(
        registered.status,
        StatusCode::CREATED,
        "{}",
        registered.text
    );
    let client = registered.body["client_id"].as_str().unwrap().to_owned();
    let server = get(&app, "/.well-known/oauth-authorization-server").await;
    assert_eq!(server.body["scopes_supported"], json!(["read", "write"]));

    // The page tells the member whether the client asks to change the workspace.
    let mut asking = authorization(&client, REDIRECT);
    asking["scope"] = json!("read write");
    for (request, requests_changes) in [(authorization(&client, REDIRECT), false), (asking, true)] {
        let prompt = send(
            &app,
            Method::GET,
            &query(&request),
            Credentials::Session(&manager),
            None,
        )
        .await;
        assert_eq!(prompt.status, StatusCode::OK, "{}", prompt.text);
        assert_eq!(prompt.body["requestsChanges"], requests_changes);
    }

    // A member whose role may make no change is not asked, and cannot allow one.
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester, &[]).await;
    let mut asking = authorization(&client, REDIRECT);
    asking["scope"] = json!("read write");
    let prompt = send(
        &app,
        Method::GET,
        &query(&asking),
        Credentials::Session(&tester),
        None,
    )
    .await;
    assert_eq!(prompt.status, StatusCode::OK, "{}", prompt.text);
    assert_eq!(prompt.body["requestsChanges"], false);
    let refused = send(
        &app,
        Method::POST,
        "/api/oauth/authorize",
        Credentials::Session(&tester),
        Some(json!({"request": asking, "allow": true, "allowChanges": true})),
    )
    .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.text);

    // The member cannot allow changes the client did not ask for.
    let unasked = send(
        &app,
        Method::POST,
        "/api/oauth/authorize",
        Credentials::Session(&manager),
        Some(json!({
            "request": authorization(&client, REDIRECT),
            "allow": true,
            "allowChanges": true,
        })),
    )
    .await;
    assert_eq!(unasked.status, StatusCode::BAD_REQUEST, "{}", unasked.text);
    assert_eq!(unasked.error(), "invalid_request");

    // Asked but not allowed: the connection only reads.
    let reader = connected(&app, &manager, &client, "read write", false, false, false).await;
    assert_eq!(reader.body["scope"], "read");
    let reader_token = reader.body["access_token"].as_str().unwrap();
    assert!(!lists_tool(&app, reader_token, "add_comment").await);

    // Asked and allowed: it reads and changes, and keeps the grant across a refresh.
    let writer = connected(&app, &manager, &client, "read write", true, false, false).await;
    assert_eq!(writer.body["scope"], "read write");
    let writer_token = writer.body["access_token"].as_str().unwrap();
    assert!(lists_tool(&app, writer_token, "add_comment").await);
    let refreshed = refresh(
        &app,
        &client,
        writer.body["refresh_token"].as_str().unwrap(),
    )
    .await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.text);
    assert_eq!(refreshed.body["scope"], "read write");
    let refreshed_token = refreshed.body["access_token"].as_str().unwrap();
    assert!(!lists_tool(&app, refreshed_token, "create_policy").await);
    let added = rpc(
        &app,
        refreshed_token,
        2,
        "tools/call",
        json!({"name": "add_comment", "arguments": {
            "idempotency_key":"oauth-comment", "record_kind": "test", "record_id": "github.change-approval", "body": "From Claude",
        }}),
    )
    .await;
    assert_eq!(added.body["result"]["isError"], false, "{}", added.text);

    // Settings shows which of the member's connections may change the workspace.
    let settings = send(
        &app,
        Method::GET,
        "/api/ai-assistant",
        Credentials::Session(&manager),
        None,
    )
    .await;
    let mut allows: Vec<bool> = settings.body["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .map(|token| {
            assert_eq!(token["scopes"], json!(["ai_assistant"]));
            token["allowsChanges"].as_bool().unwrap()
        })
        .collect();
    allows.sort_unstable();
    assert_eq!(allows, [false, true]);

    let fresh = connected(&app, &manager, &client, "read write", true, true, false).await;
    let renewed = refresh(&app, &client, fresh.body["refresh_token"].as_str().unwrap()).await;
    let access = renewed.body["access_token"].as_str().unwrap();
    assert!(lists_tool(&app, access, "create_policy").await);
    assert!(!lists_tool(&app, access, "create_asset").await);
    let broad = connected(&app, &manager, &client, "read write", true, true, true).await;
    let renewed = refresh(&app, &client, broad.body["refresh_token"].as_str().unwrap()).await;
    assert!(
        lists_tool(
            &app,
            renewed.body["access_token"].as_str().unwrap(),
            "create_asset"
        )
        .await
    );
    assert!(!lists_tool(&app, refreshed_token, "create_policy").await);
}
