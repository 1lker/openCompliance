//! Sign-in for AI assistants (OAuth 2.1), driven through the router as ChatGPT drives it.

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use tower::ServiceExt;
use url::Url;

use super::{MCP, control_with_missing_evidence, rpc, sign_in, turn};
use crate::{
    access::{self, Role},
    api_tokens::tests::{Answer, Credentials, app, database, send},
    capabilities::Preset,
};

const ORIGIN: &str = "http://127.0.0.1:3000";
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

async fn allowed_code(app: &Router, cookie: &str, client: &str) -> String {
    let decided = send(
        app,
        Method::POST,
        "/api/oauth/authorize",
        Credentials::Session(cookie),
        Some(json!({"request": authorization(client, REDIRECT), "allow": true})),
    )
    .await;
    let pairs = returned(&decided);
    assert_eq!(pair(&pairs, "state"), Some("opaque-state"));
    assert_eq!(pair(&pairs, "iss"), Some(ORIGIN));
    pair(&pairs, "code").unwrap().to_owned()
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn chatgpt_signs_a_participant_in_reads_as_them_refreshes_and_loses_access_on_revoke() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let admin = sign_in(
        &pool,
        &app,
        &workspace,
        "admin",
        Role::Operator,
        &[Preset::Administrator],
    )
    .await;
    let participant = sign_in(&pool, &app, &workspace, "nina", Role::Participant, &[]).await;

    // Discovery at the root, as the MCP authorization spec reads it.
    let resource = get(&app, "/.well-known/oauth-protected-resource/api/v1/mcp").await;
    assert_eq!(resource.status, StatusCode::OK, "{}", resource.text);
    assert_eq!(resource.body["resource"], RESOURCE);
    assert_eq!(resource.body["authorization_servers"], json!([ORIGIN]));
    let server = get(&app, "/.well-known/oauth-authorization-server").await;
    assert_eq!(server.body["issuer"], ORIGIN);
    assert_eq!(
        server.body["authorization_endpoint"],
        format!("{ORIGIN}/settings/ai-assistants")
    );
    assert_eq!(
        server.body["code_challenge_methods_supported"],
        json!(["S256"])
    );
    assert_eq!(
        server.body["authorization_response_iss_parameter_supported"],
        true
    );
    assert_eq!(
        get(&app, "/.well-known/security.txt").await.status,
        StatusCode::NOT_FOUND
    );

    // The MCP server tells a client without a token where to sign in, and that it may ask to
    // make changes as well as to read.
    let unsigned = answer(
        &app,
        Request::post("/api/v1/mcp")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(unsigned.status, StatusCode::UNAUTHORIZED);
    let challenge = unsigned.headers[header::WWW_AUTHENTICATE].to_str().unwrap();
    assert_eq!(
        challenge,
        format!(
            "Bearer resource_metadata=\"{ORIGIN}/.well-known/oauth-protected-resource/api/v1/mcp\", scope=\"read write\""
        )
    );

    // ChatGPT registers itself; a script or file address is refused.
    let refused = send(
        &app,
        Method::POST,
        "/api/oauth/register",
        Credentials::None,
        Some(json!({"redirect_uris": ["javascript:alert(1)"], "client_name": "X"})),
    )
    .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.error(), "invalid_redirect_uri");
    let registered = send(
        &app,
        Method::POST,
        "/api/oauth/register",
        Credentials::None,
        Some(json!({
            "redirect_uris": [REDIRECT],
            "client_name": "ChatGPT",
            "token_endpoint_auth_method": "none",
            "grant_types": ["authorization_code", "refresh_token"],
        })),
    )
    .await;
    assert_eq!(
        registered.status,
        StatusCode::CREATED,
        "{}",
        registered.text
    );
    assert_eq!(registered.body["token_endpoint_auth_method"], "none");
    let client = registered.body["client_id"].as_str().unwrap().to_owned();
    // The same client registering again gets the client it has.
    let again = send(
        &app,
        Method::POST,
        "/api/oauth/register",
        Credentials::None,
        Some(json!({"redirect_uris": [REDIRECT], "client_name": "ChatGPT"})),
    )
    .await;
    assert_eq!(again.status, StatusCode::CREATED, "{}", again.text);
    assert_eq!(again.body["client_id"], client.as_str());

    // The page that asks the member: an unknown client or return address keeps the browser here.
    let unknown = send(
        &app,
        Method::GET,
        &query(&authorization(
            "occ_00000000000000000000000000000000",
            REDIRECT,
        )),
        Credentials::Session(&participant),
        None,
    )
    .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
    assert_eq!(unknown.error(), "oauth_client_unknown");
    let elsewhere = send(
        &app,
        Method::GET,
        &query(&authorization(&client, "https://attacker.example/cb")),
        Credentials::Session(&participant),
        None,
    )
    .await;
    assert_eq!(elsewhere.error(), "oauth_redirect_unregistered");
    let prompt = send(
        &app,
        Method::GET,
        &query(&authorization(&client, REDIRECT)),
        Credentials::Session(&participant),
        None,
    )
    .await;
    assert_eq!(prompt.status, StatusCode::OK, "{}", prompt.text);
    assert_eq!(prompt.body["clientName"], "ChatGPT");
    assert_eq!(prompt.body["returnsTo"], "https://chatgpt.com");
    assert_eq!(prompt.body["enabled"], false);
    assert_eq!(prompt.body["problem"], Value::Null);

    // While the server is off the member cannot allow it; refusing returns access_denied.
    let off = send(
        &app,
        Method::POST,
        "/api/oauth/authorize",
        Credentials::Session(&participant),
        Some(json!({"request": authorization(&client, REDIRECT), "allow": true})),
    )
    .await;
    assert_eq!(off.status, StatusCode::CONFLICT);
    assert_eq!(off.error(), "ai_assistant_access_off");
    let denied = send(
        &app,
        Method::POST,
        "/api/oauth/authorize",
        Credentials::Session(&participant),
        Some(json!({"request": authorization(&client, REDIRECT), "allow": false})),
    )
    .await;
    let pairs = returned(&denied);
    assert_eq!(pair(&pairs, "error"), Some("access_denied"));
    assert_eq!(pair(&pairs, "iss"), Some(ORIGIN));
    let mut plain = authorization(&client, REDIRECT);
    plain["code_challenge_method"] = json!("plain");
    let not_s256 = send(
        &app,
        Method::POST,
        "/api/oauth/authorize",
        Credentials::Session(&participant),
        Some(json!({"request": plain, "allow": true})),
    )
    .await;
    assert_eq!(pair(&returned(&not_s256), "error"), Some("invalid_request"));

    assert_eq!(turn(&app, &admin, true).await.status, StatusCode::OK);
    let code = allowed_code(&app, &participant, &client).await;

    // A code gets one attempt: a wrong verifier spends it.
    let wrong = trade(&app, &client, &code, &VERIFIER.replace('d', "e")).await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);
    assert_eq!(wrong.error(), "invalid_grant");
    assert_eq!(
        trade(&app, &client, &code, VERIFIER).await.error(),
        "invalid_grant"
    );
    let code = allowed_code(&app, &participant, &client).await;
    let traded = trade(&app, &client, &code, VERIFIER).await;
    assert_eq!(traded.status, StatusCode::OK, "{}", traded.text);
    assert_eq!(traded.body["token_type"], "Bearer");
    let expires_in = traded.body["expires_in"].as_i64().unwrap();
    assert!((3590..=3600).contains(&expires_in), "{expires_in}");
    let access_token = traded.body["access_token"].as_str().unwrap().to_owned();
    let refresh_token = traded.body["refresh_token"].as_str().unwrap().to_owned();

    // The connection reads as the participant: their own work, nothing their role cannot open.
    let initialized = rpc(&app, &access_token, 1, "initialize", json!({})).await;
    assert_eq!(initialized.status, StatusCode::OK, "{}", initialized.text);
    let call = rpc(
        &app,
        &access_token,
        2,
        "tools/call",
        json!({"name": "list_controls", "arguments": {}}),
    )
    .await;
    assert_eq!(call.body["result"]["isError"], true, "{}", call.text);

    // It is one of the participant's AI assistant tokens, recorded as one they created.
    let settings = send(
        &app,
        Method::GET,
        "/api/ai-assistant",
        Credentials::Session(&participant),
        None,
    )
    .await;
    let tokens = settings.body["tokens"].as_array().unwrap();
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0]["name"], "ChatGPT");
    let token_id = tokens[0]["id"].as_str().unwrap().to_owned();
    let created: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND member_id = 'nina' AND kind = 'api_token_created'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(created, 1);

    // A refresh replaces both tokens: the old ones stop working.
    // A client that lost the answer asks again and gets the same tokens.
    let refreshed = refresh(&app, &client, &refresh_token).await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.text);
    let again = refresh(&app, &client, &refresh_token).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text);
    for token in ["access_token", "refresh_token"] {
        assert_eq!(again.body[token], refreshed.body[token], "{token}");
    }
    let next_access = refreshed.body["access_token"].as_str().unwrap().to_owned();
    let next_refresh = refreshed.body["refresh_token"].as_str().unwrap().to_owned();
    assert_eq!(
        rpc(&app, &access_token, 3, "ping", json!({})).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        rpc(&app, &next_access, 4, "ping", json!({})).await.status,
        StatusCode::OK
    );
    assert_eq!(
        refresh(&app, &client, &refresh_token).await.error(),
        "invalid_grant"
    );
    assert_eq!(
        refresh(&app, "occ_00000000000000000000000000000000", &next_refresh)
            .await
            .error(),
        "invalid_grant"
    );

    // An access token past its hour is answered like an unknown one, and not recorded.
    sqlx::query(
        "UPDATE api_tokens SET secret_expires_at = statement_timestamp() - interval '1 second'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let lapsed = rpc(&app, &next_access, 5, "ping", json!({})).await;
    assert_eq!(lapsed.status, StatusCode::UNAUTHORIZED);
    assert!(
        lapsed.headers[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .contains("error=\"invalid_token\"")
    );
    let refusals: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'api_token_refused'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(refusals, 0);
    let after_lapse = refresh(&app, &client, &next_refresh).await;
    assert_eq!(after_lapse.status, StatusCode::OK, "{}", after_lapse.text);
    let live_access = after_lapse.body["access_token"]
        .as_str()
        .unwrap()
        .to_owned();
    let live_refresh = after_lapse.body["refresh_token"]
        .as_str()
        .unwrap()
        .to_owned();

    // A refresh token used longer ago ends its own connection, and no other.
    let code = allowed_code(&app, &participant, &client).await;
    let other = trade(&app, &client, &code, VERIFIER).await;
    let other_refresh = other.body["refresh_token"].as_str().unwrap().to_owned();
    let other_next = refresh(&app, &client, &other_refresh).await;
    assert_eq!(other_next.status, StatusCode::OK, "{}", other_next.text);
    sqlx::query(
        "UPDATE oauth_used_refresh_tokens SET used_at = used_at - interval '2 minutes'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        refresh(&app, &client, &other_refresh).await.error(),
        "invalid_grant"
    );
    let other_access = other_next.body["access_token"].as_str().unwrap();
    assert_eq!(
        rpc(&app, other_access, 6, "ping", json!({})).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        rpc(&app, &live_access, 6, "ping", json!({})).await.status,
        StatusCode::OK
    );

    // The member revokes the connection in Settings: reads and refreshes stop.
    let revoked = send(
        &app,
        Method::POST,
        &format!("/api/ai-assistant/tokens/{token_id}/revoke"),
        Credentials::Session(&participant),
        None,
    )
    .await;
    assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.text);
    assert_eq!(
        rpc(&app, &live_access, 6, "ping", json!({})).await.status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        refresh(&app, &client, &live_refresh).await.error(),
        "invalid_grant"
    );

    // A code traded twice revokes the token it bought.
    let second = allowed_code(&app, &participant, &client).await;
    let bought = trade(&app, &client, &second, VERIFIER).await;
    assert_eq!(bought.status, StatusCode::OK, "{}", bought.text);
    let bought_access = bought.body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(
        rpc(&app, &bought_access, 7, "ping", json!({})).await.status,
        StatusCode::OK
    );
    assert_eq!(
        trade(&app, &client, &second, VERIFIER).await.error(),
        "invalid_grant"
    );
    assert_eq!(
        rpc(&app, &bought_access, 8, "ping", json!({})).await.status,
        StatusCode::UNAUTHORIZED
    );
    // Activity says so: the used refresh token's, the member's revoke and the replay's.
    let revocations: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'api_token_revoked'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(revocations, 3);

    // Removing the member ends the connection. Added again, they connect anew.
    let code = allowed_code(&app, &participant, &client).await;
    let left = trade(&app, &client, &code, VERIFIER).await;
    let mut connection = pool.acquire().await.unwrap();
    crate::members::store::end_access(&mut connection, &workspace, "nina", None)
        .await
        .unwrap();
    access::grant(&mut connection, &workspace, "nina", Role::Participant, None)
        .await
        .unwrap();
    let old_refresh = left.body["refresh_token"].as_str().unwrap();
    assert_eq!(
        refresh(&app, &client, old_refresh).await.error(),
        "invalid_grant"
    );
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
    let listed = send(
        app,
        Method::POST,
        &format!("{MCP}?tools=all"),
        Credentials::Token(access_token),
        Some(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})),
    )
    .await;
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
    let control = control_with_missing_evidence(&app, &manager, &workspace, "manager").await;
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
            "idempotency_key":"oauth-comment", "record_kind": "control", "record_id": control, "body": "From Claude",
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
