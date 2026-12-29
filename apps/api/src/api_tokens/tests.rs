use std::{
    io,
    path::Path,
    sync::{Arc, LazyLock, Mutex},
};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{HeaderMap, HeaderValue, Method, Request, StatusCode, header},
    response::IntoResponse,
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;
use tracing::{Dispatch, instrument::WithSubscriber, subscriber::NoSubscriber};
use tracing_subscriber::fmt::MakeWriter;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::Preset,
    route_guard::{Requirement, with_parameters},
};
use open_compliance_core::api_tokens::{
    ADMISSION, Admission, LAST_EXPIRY, Scope, Settings, guard, mint,
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const TOKENS: &str = "/api/api-tokens";
const STATUS: &str = "/api/v1/status";
const ACTIVITY: &str = "/api/workspace/activity";

pub(crate) async fn database() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

pub(crate) fn state(pool: &PgPool, public_demo: bool) -> AppState {
    AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, public_demo, public_demo).unwrap(),
        oidc: None,
        github: None,
    }
}

pub(crate) fn app(pool: &PgPool, settings: Option<Settings>) -> Router {
    let app = crate::app(state(pool, false), Path::new("unused"));
    match settings {
        Some(settings) => app.layer(Extension(settings)),
        None => app,
    }
}

async fn sign_in(pool: &PgPool, app: &Router, workspace: &str, member: &str) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, Role::Operator, None)
        .await
        .unwrap();
    let presets = [Preset::Administrator];
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(workspace)
    .bind(member)
    .bind(&presets[..])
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
    assert_eq!(answer.status, StatusCode::NO_CONTENT);
    answer.headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

/// What a request carries to prove who sent it.
#[derive(Clone, Copy)]
pub(crate) enum Credentials<'a> {
    None,
    /// A browser session's cookie, sent from the application's own pages.
    Session(&'a str),
    /// An API token's value, sent by a script.
    Token(&'a str),
}

pub(crate) struct Answer {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
    pub(crate) body: Value,
    pub(crate) text: String,
}

impl Answer {
    pub(crate) fn error(&self) -> &str {
        self.body["error"].as_str().unwrap_or_default()
    }
}

pub(crate) async fn send(
    app: &Router,
    method: Method,
    path: &str,
    credentials: Credentials<'_>,
    body: Option<Value>,
) -> Answer {
    send_with_key(app, method, path, credentials, body, None).await
}

pub(crate) async fn send_with_key(
    app: &Router,
    method: Method,
    path: &str,
    credentials: Credentials<'_>,
    body: Option<Value>,
    key: Option<&str>,
) -> Answer {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(key) = key {
        request = request.header("Idempotency-Key", key);
    }
    match credentials {
        Credentials::None => request = request.header(header::ORIGIN, ORIGIN),
        Credentials::Session(cookie) => {
            request = request
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie);
        }
        Credentials::Token(value) => {
            request = request.header(header::AUTHORIZATION, format!("Bearer {value}"));
        }
    }
    let body = match body {
        Some(body) => {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Body::from(body.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 8 * 1024 * 1024)
        .await
        .unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    Answer {
        status,
        headers,
        body: serde_json::from_str(&text).unwrap_or(Value::Null),
        text,
    }
}

async fn register(app: &Router, cookie: &str) -> Answer {
    let answer = send(app, Method::GET, TOKENS, Credentials::Session(cookie), None).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    answer
}

async fn create_named(
    app: &Router,
    cookie: &str,
    request_id: &str,
    name: &str,
    expires_on: &Value,
) -> Answer {
    send(
        app,
        Method::POST,
        TOKENS,
        Credentials::Session(cookie),
        Some(json!({
            "requestId": request_id,
            "name": name,
            "scopes": ["read_status"],
            "expiresOn": expires_on,
        })),
    )
    .await
}

/// Creates a read-status token with the form's default expiry; its ID and value.
async fn create(app: &Router, cookie: &str, name: &str) -> (String, String) {
    let expires_on = register(app, cookie).await.body["expiry"]["defaultExpiresOn"].clone();
    let request_id = format!("create-{}", name.to_lowercase().replace(' ', "-"));
    let answer = create_named(app, cookie, &request_id, name, &expires_on).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    let value = answer.body["value"].as_str().unwrap().to_owned();
    assert!(value.starts_with("oct_"));
    (
        answer.body["token"]["id"].as_str().unwrap().to_owned(),
        value,
    )
}

pub(crate) fn secret(value: &str) -> &str {
    value.rsplit_once('_').unwrap().1
}

pub(crate) async fn revoke(app: &Router, cookie: &str, id: &str) -> Answer {
    send(
        app,
        Method::POST,
        &format!("{TOKENS}/{id}/revoke"),
        Credentials::Session(cookie),
        Some(json!({})),
    )
    .await
}

/// The workspace's token events in Activity, newest first.
async fn token_events(app: &Router, cookie: &str) -> (Vec<Value>, String) {
    let answer = send(
        app,
        Method::GET,
        &format!("{ACTIVITY}?reads=include"),
        Credentials::Session(cookie),
        None,
    )
    .await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    let events = answer.body["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| {
            event["kind"]
                .as_str()
                .is_some_and(|kind| kind.starts_with("api_token_"))
        })
        .cloned()
        .collect();
    (events, answer.text)
}

fn kinds(events: &[Value]) -> Vec<&str> {
    events
        .iter()
        .map(|event| event["kind"].as_str().unwrap())
        .collect()
}

/// Whether the workspace's stored tokens or Activity rows hold `text` anywhere.
pub(crate) async fn stored(pool: &PgPool, workspace: &str, text: &str) -> bool {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM api_tokens t
                        WHERE t.workspace_id = $1 AND strpos(to_jsonb(t)::text, $2) > 0)
             OR EXISTS (SELECT 1 FROM access_events e
                        WHERE e.workspace_id = $1 AND strpos(to_jsonb(e)::text, $2) > 0)",
    )
    .bind(workspace)
    .bind(text)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn add_check(pool: &PgPool, workspace: &str, id: &str, status: &str) {
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,$2,'Fixture','Fixture evidence','fixture/evidence','2026-01-01',
                 $3::check_status,'Fixture')",
    )
    .bind(workspace)
    .bind(id)
    .bind(status)
    .execute(pool)
    .await
    .unwrap();
}

/// Log lines written while a future runs.
#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

struct SinkWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for SinkWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for Sink {
    type Writer = SinkWriter;

    fn make_writer(&'a self) -> Self::Writer {
        SinkWriter(self.0.clone())
    }
}

impl Sink {
    /// A subscriber that receives every line of the future it is given to. While one subscriber
    /// exists in the process, a log line first reached on a thread without it is switched off for
    /// the whole process, so a test running beside this one could silence a line it waits for.
    /// `SECOND` is never dropped, which keeps more than one in the process.
    fn subscriber(&self) -> Dispatch {
        static SECOND: LazyLock<Dispatch> =
            LazyLock::new(|| Dispatch::new(NoSubscriber::default()));
        LazyLock::force(&SECOND);
        Dispatch::new(
            tracing_subscriber::fmt()
                .with_writer(self.clone())
                .with_max_level(tracing::Level::TRACE)
                .finish(),
        )
    }

    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_administrator_creates_a_token_that_reads_status_until_it_is_revoked() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let admin = sign_in(&pool, &app, &workspace, "admin").await;
    add_check(&pool, &workspace, "check-passed", "passed").await;
    add_check(&pool, &workspace, "check-failed", "failed").await;
    let logs = Sink::default();
    let subscriber = logs.subscriber();
    let (id, value, register_text, status_text) = async {
        let (id, value) = create(&app, &admin, "Dashboard").await;

        let status = send(&app, Method::GET, STATUS, Credentials::Token(&value), None).await;
        assert_eq!(status.status, StatusCode::OK, "{}", status.text);
        let checks = &status.body["checks"];
        assert_eq!(
            [&checks["total"], &checks["passed"], &checks["failed"]],
            [&json!(2), &json!(1), &json!(1)]
        );
        assert_eq!(checks["insufficientEvidence"], 0);
        assert!(checks["latestCheckedAt"].is_string());

        // The register shows the token's public start and when it was used, never its value.
        let listed = register(&app, &admin).await;
        let token = &listed.body["tokens"][0];
        assert_eq!(token["id"], id.as_str());
        assert_eq!(token["state"], "active");
        assert_eq!(token["scopes"], json!(["read_status"]));
        assert!(token["lastUsedAt"].is_string());
        let hint = token["hint"].as_str().unwrap();
        assert!(value.starts_with(hint) && !hint.contains(secret(&value)));

        // A session cannot read status, and the token opens no session route.
        let with_session = send(
            &app,
            Method::GET,
            STATUS,
            Credentials::Session(&admin),
            None,
        )
        .await;
        assert_eq!(with_session.status, StatusCode::UNAUTHORIZED);
        assert_eq!(with_session.error(), "api_token_required");
        let on_session_route =
            send(&app, Method::GET, TOKENS, Credentials::Token(&value), None).await;
        assert_eq!(on_session_route.status, StatusCode::UNAUTHORIZED);

        let revoked = revoke(&app, &admin, &id).await;
        assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.text);
        assert_eq!(revoked.body["token"]["state"], "revoked");
        let refused = send(&app, Method::GET, STATUS, Credentials::Token(&value), None).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
        assert_eq!(refused.error(), "api_token_revoked");
        assert!(
            refused.headers[header::WWW_AUTHENTICATE]
                .to_str()
                .unwrap()
                .starts_with("Bearer")
        );
        // Revoking it again changes nothing and records nothing.
        assert_eq!(revoke(&app, &admin, &id).await.status, StatusCode::OK);
        (id, value, listed.text, status.text)
    }
    .with_subscriber(subscriber)
    .await;

    let (events, activity_text) = token_events(&app, &admin).await;
    assert_eq!(
        kinds(&events),
        [
            "api_token_refused",
            "api_token_revoked",
            "api_token_status_read",
            "api_token_created"
        ]
    );
    for event in &events {
        assert_eq!(event["apiTokenName"], "Dashboard");
        assert_eq!(event["memberId"], "admin");
    }
    assert_eq!(events[0]["apiTokenRefusal"], "revoked");
    // The value is in the response that created the token and nowhere else.
    let secret = secret(&value);
    for (place, text) in [
        ("the register", register_text.as_str()),
        ("the status", status_text.as_str()),
        ("Activity", activity_text.as_str()),
        ("the logs", logs.text().as_str()),
    ] {
        assert!(!text.contains(secret), "{place} shows the token's secret");
    }
    assert!(
        logs.text().contains("An API token was refused"),
        "the refusal was not logged"
    );
    assert!(!stored(&pool, &workspace, secret).await);
    assert!(stored(&pool, &workspace, &id).await);

    embedded_sign_in(&pool, &app, &workspace, &admin).await;
    scim::only_administrators_can_map_a_group_and_changes_keep_their_actor().await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_expired_or_unknown_token_is_refused_with_401_and_its_value_is_never_recorded() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let admin = sign_in(&pool, &app, &workspace, "admin").await;
    let (id, value) = create(&app, &admin, "Expiring").await;
    sqlx::query(
        "UPDATE api_tokens SET created_at = statement_timestamp() - interval '2 days',
                               expires_at = statement_timestamp() - interval '1 day'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let logs = Sink::default();
    let subscriber = logs.subscriber();
    let public_part = value
        .strip_prefix("oct_")
        .unwrap()
        .split('_')
        .next()
        .unwrap();
    let wrong_secret = format!("oct_{public_part}_{}", "0".repeat(64));
    let unknown = format!("oct_{}_{}", "0".repeat(16), "0".repeat(64));
    async {
        let expired = send(&app, Method::GET, STATUS, Credentials::Token(&value), None).await;
        assert_eq!(expired.status, StatusCode::UNAUTHORIZED);
        assert_eq!(expired.error(), "api_token_expired");
        assert!(expired.headers.contains_key(header::WWW_AUTHENTICATE));
        for (presented, error) in [
            (wrong_secret.as_str(), "api_token_invalid"),
            (unknown.as_str(), "api_token_invalid"),
            ("not-a-token", "api_token_invalid"),
        ] {
            let answer = send(
                &app,
                Method::GET,
                STATUS,
                Credentials::Token(presented),
                None,
            )
            .await;
            assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
            assert_eq!(answer.error(), error);
        }
        let without = send(&app, Method::GET, STATUS, Credentials::None, None).await;
        assert_eq!(without.status, StatusCode::UNAUTHORIZED);
        assert_eq!(without.error(), "api_token_required");
    }
    .with_subscriber(subscriber)
    .await;

    assert_eq!(
        register(&app, &admin).await.body["tokens"][0]["state"],
        "expired"
    );
    // The expired token's attempt is recorded under its name; a value no token holds is not
    // anyone's to record.
    let (events, activity_text) = token_events(&app, &admin).await;
    assert_eq!(kinds(&events), ["api_token_refused", "api_token_created"]);
    assert_eq!(events[0]["apiTokenRefusal"], "expired");
    assert_eq!(events[0]["apiTokenName"], "Expiring");
    let logs = logs.text();
    assert!(logs.contains("the secret part does not match"), "{logs}");
    for text in [activity_text.as_str(), logs.as_str()] {
        assert!(!text.contains(secret(&value)));
        assert!(!text.contains(&"0".repeat(64)));
    }
    assert!(!stored(&pool, &workspace, secret(&value)).await);
    assert!(stored(&pool, &workspace, &id).await);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_token_is_refused_with_403_outside_its_scopes_and_with_401_on_every_session_route() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let admin = sign_in(&pool, &app, &workspace, "admin").await;
    // A token holding only a scope a later release grants: this release grants it nothing.
    let Ok(minted) = mint() else {
        panic!("no token value was drawn")
    };
    sqlx::query(
        "INSERT INTO api_tokens (workspace_id, public_id, secret_digest, name, scopes,
                                 created_by_member_id, expires_at, request_id)
         VALUES ($1, $2, $3, 'Results only', ARRAY['push_check_results'], 'admin',
                 statement_timestamp() + interval '1 day', 'results-only')",
    )
    .bind(&workspace)
    .bind(&minted.public_id)
    .bind(&minted.secret_digest)
    .execute(&pool)
    .await
    .unwrap();
    let out_of_scope = send(
        &app,
        Method::GET,
        STATUS,
        Credentials::Token(&minted.value),
        None,
    )
    .await;
    assert_eq!(out_of_scope.status, StatusCode::FORBIDDEN);
    assert_eq!(out_of_scope.error(), "scope_not_granted");
    let (events, _) = token_events(&app, &admin).await;
    assert_eq!(kinds(&events), ["api_token_refused"]);
    assert_eq!(events[0]["apiTokenRefusal"], "out_of_scope");
    assert_eq!(events[0]["apiTokenName"], "Results only");

    // A current read-status token reads no evidence and changes nothing: every route that takes
    // a session answers it as a request without one.
    let (_, value) = create(&app, &admin, "Dashboard").await;
    let access = state(&pool, false).access;
    let mut failures = Vec::new();
    for route in crate::api_routes(&access).declared() {
        if matches!(
            route.requirement,
            Requirement::Public(_) | Requirement::Token(_)
        ) {
            continue;
        }
        let mut request = Request::builder()
            .method(route.method.clone())
            .uri(format!("/api{}", with_parameters(&route.path, "1")))
            .header(header::ORIGIN, ORIGIN)
            .header(header::AUTHORIZATION, format!("Bearer {value}"));
        let body = if route.method == Method::GET {
            Body::empty()
        } else {
            request = request.header(header::CONTENT_TYPE, "application/json");
            Body::from("{}")
        };
        let response = app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        if status != StatusCode::UNAUTHORIZED && status != StatusCode::SEE_OTHER {
            failures.push(format!("{} {}: {status}", route.method, route.path));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));

    for (method, path) in [
        (Method::GET, "/api/v1/webhooks"),
        (Method::POST, "/api/v1/webhooks"),
        (Method::PUT, "/api/v1/webhooks/1"),
        (Method::DELETE, "/api/v1/webhooks/1"),
    ] {
        let answer = send(&app, method, path, Credentials::Token(&value), None).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN);
        assert_eq!(answer.error(), "scope_not_granted");
    }
    verify_webhook_scope(&pool, &admin, &workspace).await;
    automation_scopes_are_independent_and_follow_current_permissions().await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_token_over_its_rate_limit_is_refused_with_429_until_its_minute_ends() {
    let pool = database().await;
    let app = app(
        &pool,
        Some(Settings {
            default_days: 30,
            max_days: 366,
            requests_per_minute: 2,
        }),
    );
    let workspace = access::random_token().unwrap();
    let admin = sign_in(&pool, &app, &workspace, "admin").await;
    let (_, value) = create(&app, &admin, "Busy").await;
    let (_, other) = create(&app, &admin, "Quiet").await;
    assert_eq!(register(&app, &admin).await.body["requestsPerMinute"], 2);
    let unchanged_headers = |answer: &Answer| {
        assert!(
            !answer
                .headers
                .keys()
                .any(|name| name.as_str().starts_with("ratelimit-"))
        );
    };
    for _ in 0..2 {
        let answer = send(&app, Method::GET, STATUS, Credentials::Token(&value), None).await;
        assert_eq!(answer.status, StatusCode::OK);
        unchanged_headers(&answer);
    }
    let limited = send(&app, Method::GET, STATUS, Credentials::Token(&value), None).await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    // Each token has its own limit: another token of the workspace still reads.
    let unaffected = send(&app, Method::GET, STATUS, Credentials::Token(&other), None).await;
    assert_eq!(unaffected.status, StatusCode::OK, "{}", unaffected.text);
    assert_eq!(limited.error(), "rate_limited");
    unchanged_headers(&limited);
    let retry_after: i64 = limited.headers[header::RETRY_AFTER]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&retry_after), "{retry_after}");
    sqlx::query(
        "UPDATE api_tokens SET window_started_at = window_started_at - interval '1 minute'
         WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let next_minute = send(&app, Method::GET, STATUS, Credentials::Token(&value), None).await;
    assert_eq!(next_minute.status, StatusCode::OK);
    let (events, _) = token_events(&app, &admin).await;
    assert_eq!(
        kinds(&events),
        [
            "api_token_status_read",
            "api_token_status_read",
            "api_token_status_read",
            "api_token_status_read",
            "api_token_created",
            "api_token_created"
        ]
    );

    // Both independently valid credentials now compete for one shared slot.
    let elsewhere = access::random_token().unwrap();
    let owner = sign_in(&pool, &app, &elsewhere, "admin").await;
    let (_, separate) = create(&app, &owner, "Independent").await;
    let mut deployment = state(&pool, false);
    deployment.access.multi_workspace = true;
    deployment.access.workspace_requests_per_minute = 1;
    let token_limited =
        crate::app(deployment.clone(), Path::new("unused")).layer(Extension(Settings {
            requests_per_minute: 1,
            ..Settings::default()
        }));
    // The single-mode request above already used this token's slot. Neither that
    // request nor a rejection at the token limit may create workspace counters.
    let rejected = send(
        &token_limited,
        Method::GET,
        STATUS,
        Credentials::Token(&value),
        None,
    )
    .await;
    assert_eq!(rejected.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(rejected.error(), "rate_limited");
    assert_eq!(rejected.text, limited.text);
    assert_eq!(rejected.headers["ratelimit-limit"], "1");
    assert_eq!(rejected.headers["ratelimit-remaining"], "0");
    assert_eq!(
        rejected.headers["ratelimit-reset"],
        rejected.headers[header::RETRY_AFTER]
    );
    assert!(
        sqlx::query_scalar::<_, bool>(
            "SELECT NOT EXISTS(SELECT FROM workspace_request_windows WHERE workspace_id=$1)
            AND NOT EXISTS(SELECT FROM workspace_daily_usage WHERE workspace_id=$1)"
        )
        .bind(&workspace)
        .fetch_one(&pool)
        .await
        .unwrap()
    );
    let shared = crate::app(deployment, Path::new("unused"));
    let (first, second) = tokio::join!(
        send(
            &shared,
            Method::GET,
            STATUS,
            Credentials::Token(&value),
            None
        ),
        send(
            &shared,
            Method::GET,
            STATUS,
            Credentials::Token(&other),
            None
        )
    );
    let (allowed, denied) = if first.status == StatusCode::OK {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(allowed.status, StatusCode::OK);
    assert_eq!(allowed.headers["ratelimit-limit"], "1");
    assert_eq!(allowed.headers["ratelimit-remaining"], "0");
    assert!(allowed.headers.contains_key("ratelimit-reset"));
    assert_eq!(denied.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(denied.error(), "rate_limited");
    assert_eq!(
        denied.headers["ratelimit-reset"],
        denied.headers[header::RETRY_AFTER]
    );
    assert_eq!(
        send(
            &shared,
            Method::GET,
            STATUS,
            Credentials::Token(&separate),
            None
        )
        .await
        .status,
        StatusCode::OK
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_token_revoked_or_expired_after_it_reached_its_limit_has_its_first_refusal_recorded() {
    let pool = database().await;
    let app = app(
        &pool,
        Some(Settings {
            default_days: 30,
            max_days: 366,
            requests_per_minute: 1,
        }),
    );
    let workspace = access::random_token().unwrap();
    let admin = sign_in(&pool, &app, &workspace, "admin").await;
    let (revoked_id, revoked) = create(&app, &admin, "Revoked").await;
    let (expired_id, expired) = create(&app, &admin, "Expired").await;
    // Each token makes the one request its minute allows; then one is revoked and the other
    // expires within that minute.
    for value in [&revoked, &expired] {
        let answer = send(&app, Method::GET, STATUS, Credentials::Token(value), None).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
    }
    assert_eq!(
        revoke(&app, &admin, &revoked_id).await.status,
        StatusCode::OK
    );
    sqlx::query(
        "UPDATE api_tokens SET created_at = statement_timestamp() - interval '2 days',
                               window_started_at = statement_timestamp() - interval '10 seconds',
                               expires_at = statement_timestamp() - interval '5 seconds'
         WHERE workspace_id = $1 AND id = $2::bigint",
    )
    .bind(&workspace)
    .bind(&expired_id)
    .execute(&pool)
    .await
    .unwrap();

    let logs = Sink::default();
    let subscriber = logs.subscriber();
    async {
        for (value, error) in [
            (&revoked, "api_token_revoked"),
            (&expired, "api_token_expired"),
        ] {
            for _ in 0..3 {
                let answer = send(&app, Method::GET, STATUS, Credentials::Token(value), None).await;
                assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
                assert_eq!(answer.error(), error);
            }
        }
    }
    .with_subscriber(subscriber)
    .await;

    // The first refusal of each is in Activity and the log; the ones after it, past the limit
    // in the same minute, are not.
    let (events, _) = token_events(&app, &admin).await;
    let refusals: Vec<(&str, &str)> = events
        .iter()
        .filter(|event| event["kind"] == "api_token_refused")
        .map(|event| {
            (
                event["apiTokenName"].as_str().unwrap(),
                event["apiTokenRefusal"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(refusals, [("Expired", "expired"), ("Revoked", "revoked")]);
    assert_eq!(
        logs.text().matches("An API token was refused").count(),
        2,
        "{}",
        logs.text()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_token_revoked_after_admission_is_refused_by_its_route_with_bearer_and_recorded() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let admin = sign_in(&pool, &app, &workspace, "admin").await;
    let (id, value) = create(&app, &admin, "Raced").await;
    assert_eq!(revoke(&app, &admin, &id).await.status, StatusCode::OK);

    // The route's own guard runs after admission; here the revocation committed in between.
    let mut headers = HeaderMap::new();
    headers.insert(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {value}")).unwrap(),
    );
    let admission = Admission {
        scope: Scope::ReadStatus,
        write: false,
    };
    let Err(refusal) = ADMISSION
        .scope(admission, guard(&state(&pool, false), &headers))
        .await
    else {
        panic!("the revoked token was let through");
    };
    let response = refusal.into_response();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        response
            .headers()
            .get(header::WWW_AUTHENTICATE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("Bearer")),
        "{:?}",
        response.headers()
    );
    let body = to_bytes(response.into_body(), 1024).await.unwrap();
    let body: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(body["error"], "api_token_revoked");
    let (events, _) = token_events(&app, &admin).await;
    assert_eq!(
        kinds(&events),
        [
            "api_token_refused",
            "api_token_revoked",
            "api_token_created"
        ]
    );
    assert_eq!(events[0]["apiTokenRefusal"], "revoked");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_register_pages_newest_first_by_next_after_and_refuses_a_malformed_cursor() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let admin = sign_in(&pool, &app, &workspace, "admin").await;
    let created: Vec<i64> = sqlx::query_scalar(
        "INSERT INTO api_tokens (workspace_id, public_id, secret_digest, name, scopes,
                                 created_by_member_id, expires_at, request_id)
         SELECT $1, substr(md5(random()::text || n::text), 1, 16), decode(repeat('00', 32), 'hex'),
                'Token ' || n, ARRAY['read_status'], 'admin',
                statement_timestamp() + interval '1 day', 'page-' || n
         FROM generate_series(1, 65) AS n
         RETURNING id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();

    let mut pages: Vec<Vec<i64>> = Vec::new();
    let mut path = TOKENS.to_owned();
    loop {
        let answer = send(&app, Method::GET, &path, Credentials::Session(&admin), None).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
        pages.push(
            answer.body["tokens"]
                .as_array()
                .unwrap()
                .iter()
                .map(|token| token["id"].as_str().unwrap().parse().unwrap())
                .collect(),
        );
        match answer.body["nextAfter"].as_str() {
            Some(after) => {
                assert_eq!(after, pages.last().unwrap().last().unwrap().to_string());
                path = format!("{TOKENS}?after={after}");
            }
            None => break,
        }
        assert!(pages.len() < 65, "the register never ends");
    }
    // Every token once, newest first, across more than one page of the same size.
    assert!(pages.len() > 1, "{pages:?}");
    let size = pages[0].len();
    assert!(
        pages[..pages.len() - 1]
            .iter()
            .all(|page| page.len() == size)
    );
    let mut expected = created;
    expected.sort_unstable_by(|left, right| right.cmp(left));
    assert_eq!(pages.concat(), expected);

    for cursor in ["abc", "0", "-1", "01", "1.5", "", "9223372036854775808"] {
        let answer = send(
            &app,
            Method::GET,
            &format!("{TOKENS}?after={cursor}"),
            Credentials::Session(&admin),
            None,
        )
        .await;
        assert_eq!(
            (answer.status, answer.error()),
            (StatusCode::BAD_REQUEST, "invalid_request"),
            "after={cursor}: {}",
            answer.text
        );
    }
    let unknown = send(
        &app,
        Method::GET,
        &format!("{TOKENS}?before=1"),
        Credentials::Session(&admin),
        None,
    )
    .await;
    assert_eq!(unknown.status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_token_event_names_a_token_of_its_own_workspace_and_only_a_refusal_has_a_reason() {
    let pool = database().await;
    let app = app(&pool, None);
    let first = access::random_token().unwrap();
    let second = access::random_token().unwrap();
    let first_admin = sign_in(&pool, &app, &first, "admin").await;
    sign_in(&pool, &app, &second, "admin").await;
    let (id, _) = create(&app, &first_admin, "Own").await;
    let insert = |workspace: &str, kind: &str, token: Option<&str>, reason: Option<&str>| {
        sqlx::query(
            "INSERT INTO access_events (workspace_id, member_id, kind, api_token_id, api_token_refusal)
             VALUES ($1, 'admin', $2, $3::bigint, $4)",
        )
        .bind(workspace.to_owned())
        .bind(kind.to_owned())
        .bind(token.map(str::to_owned))
        .bind(reason.map(str::to_owned))
        .execute(&pool)
    };
    let id = id.as_str();
    insert(
        first.as_str(),
        "api_token_refused",
        Some(id),
        Some("revoked"),
    )
    .await
    .unwrap();
    for (workspace, kind, token, reason) in [
        (&second, "api_token_status_read", Some(id), None),
        (&first, "api_token_status_read", None, None),
        (&first, "api_token_refused", Some(id), None),
        (&first, "api_token_status_read", Some(id), Some("expired")),
        (&first, "signed_in", Some(id), None),
        (
            &first,
            "api_token_status_read",
            Some("9223372036854775807"),
            None,
        ),
    ] {
        assert!(
            insert(workspace.as_str(), kind, token, reason)
                .await
                .is_err(),
            "{kind} with {token:?} and {reason:?} in {workspace} was stored"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn another_workspace_neither_sees_nor_revokes_a_token_and_each_token_reads_its_own_workspace()
{
    let pool = database().await;
    let app = app(&pool, None);
    let first = access::random_token().unwrap();
    let second = access::random_token().unwrap();
    let first_admin = sign_in(&pool, &app, &first, "admin").await;
    let second_admin = sign_in(&pool, &app, &second, "admin").await;
    add_check(&pool, &first, "check-passed", "passed").await;
    let (first_id, first_value) = create(&app, &first_admin, "First").await;
    let (_, second_value) = create(&app, &second_admin, "Second").await;

    let listed = register(&app, &second_admin).await;
    assert_eq!(listed.body["tokens"].as_array().unwrap().len(), 1);
    assert!(!listed.text.contains(&format!("\"id\":\"{first_id}\"")));
    let elsewhere = revoke(&app, &second_admin, &first_id).await;
    let missing = revoke(&app, &second_admin, "9007199254740991").await;
    assert_eq!(elsewhere.status, StatusCode::NOT_FOUND);
    assert_eq!(elsewhere.text, missing.text);

    let first_status = send(
        &app,
        Method::GET,
        STATUS,
        Credentials::Token(&first_value),
        None,
    )
    .await;
    assert_eq!(first_status.status, StatusCode::OK);
    assert_eq!(first_status.body["checks"]["total"], 1);
    let second_status = send(
        &app,
        Method::GET,
        STATUS,
        Credentials::Token(&second_value),
        None,
    )
    .await;
    assert_eq!(second_status.body["checks"]["total"], 0);
    let (events, _) = token_events(&app, &second_admin).await;
    assert_eq!(
        kinds(&events),
        ["api_token_status_read", "api_token_created"]
    );
    assert!(events.iter().all(|event| event["apiTokenName"] == "Second"));

    scim::directory_access_requires_workspace_scope_and_an_active_admin().await;
    service_lifecycle().await;
}

async fn service_lifecycle() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let creator = sign_in(&pool, &app, &workspace, "creator").await;
    let admin = sign_in(&pool, &app, &workspace, "admin").await;
    let other = sign_in(&pool, &app, &access::random_token().unwrap(), "admin").await;
    let expiry = register(&app, &admin).await.body["expiry"]["defaultExpiresOn"].clone();
    let session = Credentials::Session(&creator);
    let rotate = "/api/v1/service-account/tokens";
    let mut body = json!({"name":"Build reports","requestId":"build","expiresOn":expiry,"serviceAccount":true});
    for (service, scope, status) in [
        (true, "ai_assistant", 400),
        (true, "ai_assistant_write", 400),
        (true, "scim", 400),
        (false, "rotate_token", 400),
        (true, "record_changes", 403),
        (true, "create_evidence", 403),
    ] {
        body["serviceAccount"] = json!(service);
        body["scopes"] = json!([scope]);
        assert_eq!(
            send(&app, Method::POST, TOKENS, session, Some(body.clone()))
                .await
                .status
                .as_u16(),
            status
        );
    }
    body["scopes"] = json!(["read_status", "rotate_token"]);
    let created = send(&app, Method::POST, TOKENS, session, Some(body.clone())).await;
    let replay = send(&app, Method::POST, TOKENS, session, Some(body.clone())).await;
    assert_eq!(replay.status, StatusCode::OK);
    assert!(replay.body["value"].is_null());
    assert_eq!(created.status, StatusCode::OK, "{}", created.error());
    let account = created.body["token"]["serviceAccountId"].as_str().unwrap();
    let value = created.body["value"].as_str().unwrap();
    let bearer = Credentials::Token(value);
    assert!(!stored(&pool, &workspace, secret(value)).await);
    assert_eq!(
        send(&app, Method::GET, TOKENS, bearer, None).await.status,
        StatusCode::UNAUTHORIZED
    );
    for suffix in ["revoke", "grants/revoke", "responsible"] {
        let mut answers = vec![];
        for id in [account, "9007199254740991"] {
            let r = send(
                &app,
                Method::POST,
                &format!("/api/service-accounts/{id}/{suffix}"),
                Credentials::Session(&other),
                Some(json!({"kind":"rule","id":"other"})),
            )
            .await;
            assert_eq!(r.status, StatusCode::NOT_FOUND);
            answers.push(r.text);
        }
        assert_eq!(answers[0], answers[1]);
    }
    let rotation_id = "0d788eaa-b24f-4c94-89b2-76cec4c0ba59";
    let request = json!({"expiresOn":expiry,"requestId":rotation_id});
    let issued = send(&app, Method::POST, rotate, bearer, Some(request.clone())).await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.error());
    let recovered = send(&app, Method::POST, rotate, bearer, Some(request.clone())).await;
    assert_eq!(recovered.status, StatusCode::OK, "{}", recovered.error());
    let issued_value = issued.body["value"].as_str().unwrap();
    assert!(recovered.body["value"] == issued_value);
    assert!(!stored(&pool, &workspace, secret(issued_value)).await);
    assert!(!stored(&pool, &workspace, rotation_id).await);
    for invalid in [
        json!({"expiresOn":expiry}),
        json!({"expiresOn":expiry,"requestId":"0d788eaa-b24f-4c94-89b2-76cec4c0ba58"}),
        json!({"expiresOn":"2000-01-01","requestId":rotation_id}),
    ] {
        assert_eq!(
            send(&app, Method::POST, rotate, bearer, Some(invalid))
                .await
                .status,
            StatusCode::UNAUTHORIZED
        );
    }
    let current = send(&app, Method::POST, TOKENS, session, Some(body)).await;
    assert_eq!(current.body["token"]["state"], "active");
    assert!(current.body["value"].is_null());
    assert_eq!(
        current.body["token"]["createdAt"],
        created.body["token"]["createdAt"]
    );
    assert!(current.body["token"]["lastRotatedAt"].is_string());
    assert!(issued_value.starts_with(current.body["token"]["hint"].as_str().unwrap()));
    // Keep the successor valid and current, but age the recovery window alone.
    let age = "UPDATE api_tokens SET created_at = statement_timestamp() - make_interval(mins => $2)
               WHERE workspace_id=$1 AND service_account_id=$3 AND NOT replaced";
    for (minutes, expected) in [(6, StatusCode::UNAUTHORIZED), (0, StatusCode::OK)] {
        sqlx::query(age)
            .bind(&workspace)
            .bind(minutes)
            .bind(account.parse::<i64>().unwrap())
            .execute(&pool)
            .await
            .unwrap();
        let retry = send(&app, Method::POST, rotate, bearer, Some(request.clone())).await;
        assert_eq!(retry.status, expected);
        if minutes == 6 {
            assert_eq!(retry.error(), "api_token_revoked");
        }
    }
    let original = bearer;
    let bearer = Credentials::Token(issued_value);
    sqlx::query("DELETE FROM workspace_members WHERE workspace_id=$1 AND member_id='creator'")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    assert_eq!(
        send(&app, Method::GET, STATUS, bearer, None).await.status,
        StatusCode::OK
    );
    let replacement = json!({"expiresOn":expiry});
    assert_eq!(
        send(
            &app,
            Method::POST,
            rotate,
            bearer,
            Some(json!({"expiresOn":expiry,"scopes":["scim"]}))
        )
        .await
        .status,
        StatusCode::BAD_REQUEST
    );
    let (one, two) = tokio::join!(
        send(
            &app,
            Method::POST,
            rotate,
            bearer,
            Some(replacement.clone())
        ),
        send(&app, Method::POST, rotate, bearer, Some(replacement))
    );
    let (winner, loser) = if one.status == StatusCode::OK {
        (one, two)
    } else {
        (two, one)
    };
    assert_eq!(winner.status, StatusCode::OK, "{}", winner.error());
    assert_eq!(loser.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        send(&app, Method::POST, rotate, original, Some(request))
            .await
            .status,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send(&app, Method::GET, STATUS, bearer, None).await.error(),
        "api_token_revoked"
    );
    let next = Credentials::Token(winner.body["value"].as_str().unwrap());
    assert_eq!(
        send(&app, Method::GET, STATUS, next, None).await.status,
        StatusCode::OK
    );
    let limited = self::app(
        &pool,
        Some(Settings {
            requests_per_minute: 1,
            ..Settings::default()
        }),
    );
    let throttled = send(
        &limited,
        Method::POST,
        rotate,
        next,
        Some(json!({"expiresOn":expiry})),
    )
    .await;
    assert_eq!(throttled.status, StatusCode::TOO_MANY_REQUESTS);
    let listed = register(&app, &admin).await;
    assert_eq!(listed.body["tokens"].as_array().unwrap().len(), 1);
    assert_eq!(listed.body["tokens"][0]["createdBy"]["id"], "creator");
    assert_eq!(listed.body["tokens"][0]["serviceAccountId"], account);
    // The creator left, so nobody in the workspace answers for the account until it is handed on.
    assert_eq!(listed.body["tokens"][0]["responsible"]["id"], "creator");
    assert_eq!(listed.body["tokens"][0]["responsible"]["active"], false);
    let responsible = format!("/api/service-accounts/{account}/responsible");
    let hand_to = |member: &str| json!({ "memberId": member });
    let refused = send(
        &app,
        Method::POST,
        &responsible,
        Credentials::Session(&admin),
        Some(hand_to("creator")),
    )
    .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert_eq!(refused.error(), "service_account_responsible_not_eligible");
    for _ in 0..2 {
        let handed = send(
            &app,
            Method::POST,
            &responsible,
            Credentials::Session(&admin),
            Some(hand_to("admin")),
        )
        .await;
        assert_eq!(handed.status, StatusCode::OK, "{}", handed.error());
        assert_eq!(handed.body["token"]["responsible"]["id"], "admin");
        assert_eq!(handed.body["token"]["responsible"]["active"], true);
        assert_eq!(handed.body["token"]["createdBy"]["id"], "creator");
    }
    // Naming the member who already answers for it records nothing more.
    let reassigned: Vec<Value> = sqlx::query_scalar(
        "SELECT service_responsibility FROM access_events
         WHERE workspace_id = $1 AND kind = 'service_account_reassigned' AND api_token_id = $2",
    )
    .bind(&workspace)
    .bind(account.parse::<i64>().unwrap())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(reassigned, [json!({ "from": "creator", "to": "admin" })]);
    assert_eq!(
        register(&app, &admin).await.body["tokens"][0]["responsible"]["id"],
        "admin"
    );
    let final_request = json!({"expiresOn":expiry,"requestId":"8e38d27d811c461da37af22d1e32cb08"});
    let last = send(
        &app,
        Method::POST,
        rotate,
        next,
        Some(final_request.clone()),
    )
    .await;
    assert_eq!(last.status, StatusCode::OK);
    let retry = send(
        &app,
        Method::POST,
        rotate,
        next,
        Some(final_request.clone()),
    )
    .await;
    assert_eq!(retry.status, StatusCode::OK);
    assert!(last.body["value"] == retry.body["value"]);
    let revoked = send(
        &app,
        Method::POST,
        &format!("/api/service-accounts/{account}/revoke"),
        Credentials::Session(&admin),
        None,
    )
    .await;
    assert_eq!(revoked.status, StatusCode::OK);
    let after_revoke = send(
        &app,
        Method::POST,
        &responsible,
        Credentials::Session(&admin),
        Some(hand_to("admin")),
    )
    .await;
    assert_eq!(after_revoke.status, StatusCode::CONFLICT);
    assert_eq!(after_revoke.error(), "api_token_revoked");
    let recovery = send(&app, Method::POST, rotate, next, Some(final_request)).await;
    assert_eq!(recovery.status, StatusCode::UNAUTHORIZED);
    assert_eq!(recovery.error(), "api_token_revoked");
    assert_eq!(
        send(
            &app,
            Method::GET,
            STATUS,
            Credentials::Token(last.body["value"].as_str().unwrap()),
            None
        )
        .await
        .error(),
        "api_token_revoked"
    );
    assert_eq!(
        send(&app, Method::GET, STATUS, next, None).await.error(),
        "api_token_revoked"
    );
    let (_, events) = token_events(&app, &admin).await;
    assert!(events.contains("service_token_rotated") && events.contains("Build reports"));
    assert!(events.contains("service_request_refused"));
    assert!(!events.contains(value));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_new_token_needs_a_name_a_scope_and_an_allowed_expiry_and_a_repeated_request_creates_one()
{
    let pool = database().await;
    let app = app(
        &pool,
        Some(Settings {
            default_days: 7,
            max_days: 10,
            requests_per_minute: 60,
        }),
    );
    let workspace = access::random_token().unwrap();
    let admin = sign_in(&pool, &app, &workspace, "admin").await;
    let expiry = register(&app, &admin).await.body["expiry"].clone();
    let date = |key: &str| {
        chrono::NaiveDate::parse_from_str(expiry[key].as_str().unwrap(), "%Y-%m-%d").unwrap()
    };
    let earliest = date("earliestExpiresOn");
    assert_eq!(
        date("defaultExpiresOn") - earliest,
        chrono::Duration::days(6)
    );
    assert_eq!(
        date("latestExpiresOn") - earliest,
        chrono::Duration::days(9)
    );
    let day = |date: chrono::NaiveDate| json!(date.to_string());

    for (body, status, error) in [
        (
            json!({"requestId": "r-today", "name": "N", "scopes": ["read_status"],
                   "expiresOn": day(earliest - chrono::Duration::days(1))}),
            StatusCode::BAD_REQUEST,
            "invalid_expiry",
        ),
        (
            json!({"requestId": "r-late", "name": "N", "scopes": ["read_status"],
                   "expiresOn": day(date("latestExpiresOn") + chrono::Duration::days(1))}),
            StatusCode::UNPROCESSABLE_ENTITY,
            "expiry_too_late",
        ),
        (
            json!({"requestId": "r-name", "name": " ", "scopes": ["read_status"],
                   "expiresOn": expiry["defaultExpiresOn"]}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            json!({"requestId": "r-none", "name": "N", "scopes": [],
                   "expiresOn": expiry["defaultExpiresOn"]}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            json!({"requestId": "r-admin", "name": "N", "scopes": ["manage_members"],
                   "expiresOn": expiry["defaultExpiresOn"]}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (
            json!({"requestId": "r-missing", "name": "N", "scopes": ["read_status"]}),
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
    ] {
        let answer = send(
            &app,
            Method::POST,
            TOKENS,
            Credentials::Session(&admin),
            Some(body),
        )
        .await;
        assert_eq!(
            (answer.status, answer.error()),
            (status, error),
            "{}",
            answer.text
        );
    }
    assert_eq!(register(&app, &admin).await.body["tokens"], json!([]));

    // A repeat of an unused token's request replaces its value; once used, it shows none.
    let default = expiry["defaultExpiresOn"].clone();
    let first = create_named(&app, &admin, "r-once", "Nightly", &default).await;
    let again = create_named(&app, &admin, "r-once", "Nightly", &default).await;
    assert_eq!(again.status, StatusCode::OK);
    assert_eq!(again.body["token"]["id"], first.body["token"]["id"]);
    let (first_value, value) = (
        first.body["value"].as_str().unwrap(),
        again.body["value"].as_str().unwrap(),
    );
    assert_ne!(first_value, value);
    let replaced = send(
        &app,
        Method::GET,
        STATUS,
        Credentials::Token(first_value),
        None,
    )
    .await;
    assert_eq!(replaced.status, StatusCode::UNAUTHORIZED);
    let used = send(&app, Method::GET, STATUS, Credentials::Token(value), None).await;
    assert_eq!(used.status, StatusCode::OK);
    let after_use = create_named(&app, &admin, "r-once", "Nightly", &default).await;
    assert_eq!(after_use.status, StatusCode::OK);
    assert_eq!(after_use.body["value"], Value::Null);
    let changed = create_named(&app, &admin, "r-once", "Weekly", &default).await;
    assert_eq!(changed.status, StatusCode::CONFLICT);
    assert_eq!(changed.error(), "request_id_reused");
    let (events, _) = token_events(&app, &admin).await;
    assert_eq!(
        kinds(&events),
        ["api_token_status_read", "api_token_created"]
    );
}

/// The startup check keeps today plus the maximum on or before the last date the API can write, by
/// the server's clock then. A server that keeps running, or a database clock a day ahead, reaches
/// that date plus one: the register and a new token must still stay on the last date.
#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn no_expiry_is_offered_or_stored_past_the_last_date_the_api_can_write() {
    let pool = database().await;
    let tomorrow: chrono::NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date + 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    let days_past_the_end = i32::try_from((LAST_EXPIRY - tomorrow).num_days() + 2).unwrap();
    let app = app(
        &pool,
        Some(Settings {
            default_days: days_past_the_end,
            max_days: days_past_the_end,
            requests_per_minute: 60,
        }),
    );
    let workspace = access::random_token().unwrap();
    let admin = sign_in(&pool, &app, &workspace, "admin").await;
    let expiry = register(&app, &admin).await.body["expiry"].clone();
    assert_eq!(expiry["defaultExpiresOn"], json!("9999-12-31"));
    assert_eq!(expiry["latestExpiresOn"], json!("9999-12-31"));

    let last = create_named(&app, &admin, "r-last", "Last day", &json!("9999-12-31")).await;
    assert_eq!(last.status, StatusCode::OK, "{}", last.text);
    assert_eq!(
        last.body["token"]["expiresAt"],
        json!("9999-12-31T00:00:00Z")
    );
    let value = last.body["value"].as_str().unwrap();
    let read = send(&app, Method::GET, STATUS, Credentials::Token(value), None).await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.text);

    let past = create_named(&app, &admin, "r-past", "Past it", &json!("+10000-01-01")).await;
    assert_eq!(
        (past.status, past.error()),
        (StatusCode::UNPROCESSABLE_ENTITY, "expiry_too_late"),
        "{}",
        past.text
    );
    let tokens = register(&app, &admin).await.body["tokens"].clone();
    assert_eq!(tokens.as_array().unwrap().len(), 1, "{tokens}");
    assert_eq!(tokens[0]["expiresAt"], json!("9999-12-31T00:00:00Z"));
}

#[tokio::test]
async fn token_routes_are_unavailable_in_public_demo_mode() {
    let pool = PgPoolOptions::new()
        .connect_lazy("postgres://unused@127.0.0.1:9/unused")
        .unwrap();
    let app = crate::app(state(&pool, true), Path::new("unused"));
    let Ok(minted) = mint() else {
        panic!("no token value was drawn")
    };
    let value = minted.value;
    let answer = send(&app, Method::GET, STATUS, Credentials::Token(&value), None).await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
    let create = json!({
        "requestId": "demo", "name": "N", "scopes": ["read_status"], "expiresOn": "2099-01-01",
    });
    for (method, path, body) in [
        (Method::GET, TOKENS.to_owned(), None),
        (Method::POST, TOKENS.to_owned(), Some(create)),
        (Method::POST, format!("{TOKENS}/1/revoke"), Some(json!({}))),
    ] {
        let answer = send(&app, method.clone(), &path, Credentials::None, body).await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{method} {path}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_token_tracks_administration_from_a_custom_role() {
    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = sign_in(&pool, &app, &workspace, "admin").await;
    sqlx::query(
        "WITH added AS (
            INSERT INTO workspace_custom_roles (workspace_id, name, grants)
            VALUES ($1, 'Operations', $2) RETURNING id
         )
         UPDATE workspace_members SET custom_role_id = (SELECT id FROM added),
            presets = ARRAY['contributor']::member_preset[]
         WHERE workspace_id=$1 AND member_id='admin'",
    )
    .bind(&workspace)
    .bind(json!([{"capability":"workspace_administration","reach":"workspace"}]))
    .execute(&pool)
    .await
    .unwrap();
    // They connect Slack for members they may manage, never for one with more permissions.
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, member_id, role, presets) VALUES
            ($1, 'helper', 'operator', ARRAY['contributor']::member_preset[]),
            ($1, 'lead', 'operator', ARRAY['administrator']::member_preset[])",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    for (mapped, refused) in [("lead", true), ("helper", false)] {
        let connection = json!({"team": "T1", "secret": "synthetic-signing-secret",
            "users": [{"remote": "U1", "memberId": mapped}]});
        let answer = send(
            &app,
            Method::PUT,
            "/api/task-sync-settings/slack",
            Credentials::Session(&cookie),
            Some(connection),
        )
        .await;
        if refused {
            assert_eq!(answer.status, StatusCode::CONFLICT);
            assert_eq!(answer.error(), "member_has_more_rights");
        } else if answer.status != StatusCode::OK {
            // The fixture need not have a server encryption secret. This check follows permission.
            assert_eq!(answer.status, StatusCode::CONFLICT);
            assert_eq!(answer.error(), "encryption_not_configured");
        }
    }
    let (_, value) = create(&app, &cookie, "Operations").await;
    let token = Credentials::Token(&value);
    let response = send(&app, Method::GET, STATUS, token, None).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.text);
    sqlx::query("UPDATE workspace_members SET custom_role_id=NULL WHERE workspace_id=$1")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    let response = send(&app, Method::GET, STATUS, token, None).await;
    assert_eq!(response.status, StatusCode::UNAUTHORIZED);
    assert_eq!(response.error(), "api_token_invalid");

    scim::manual_roles_and_token_owners_survive_membership_changes().await;
}

async fn automation_scopes_are_independent_and_follow_current_permissions() {
    async fn manager(pool: &PgPool, app: &Router, workspace: &str) -> String {
        let cookie = sign_in(pool, app, workspace, "admin").await;
        sqlx::query("UPDATE workspace_members SET presets=$2 WHERE workspace_id=$1")
            .bind(workspace)
            .bind(&[Preset::Administrator, Preset::ComplianceManager][..])
            .execute(pool)
            .await
            .unwrap();
        cookie
    }

    let pool = database().await;
    let app = app(&pool, None);
    let workspace = access::random_token().unwrap();
    let cookie = manager(&pool, &app, &workspace).await;
    let expiry = register(&app, &cookie).await.body["expiry"]["defaultExpiresOn"].clone();
    let directory = format!("/api/v1/scim/v2/{workspace}/Users");
    let routes = [
        ("read_records", Method::GET, "/api/v1/records?kind=controls"),
        ("create_evidence", Method::POST, "/api/v1/evidence"),
        (
            "run_connector_check",
            Method::POST,
            "/api/v1/connector-runs",
        ),
        (
            "export_audit_handoff",
            Method::POST,
            "/api/v1/audit-handoffs",
        ),
        ("read_status", Method::GET, STATUS),
        ("scim", Method::GET, directory.as_str()),
        ("write_controls", Method::POST, "/api/v1/controls"),
        ("write_risks", Method::POST, "/api/v1/risks"),
        ("write_policies", Method::POST, "/api/v1/policies"),
        ("write_vendors", Method::POST, "/api/v1/vendors"),
        ("write_tasks", Method::POST, "/api/v1/tasks"),
        (
            "manage_frameworks",
            Method::PUT,
            "/api/v1/frameworks/aicpa-soc2",
        ),
        (
            "read_code_check_settings",
            Method::GET,
            "/api/v1/code-check-settings",
        ),
        (
            "push_code_check_results",
            Method::POST,
            "/api/v1/code-check-results",
        ),
    ];
    let mut values = Vec::new();
    for (scope, _, _) in &routes {
        let created = send(
            &app,
            Method::POST,
            TOKENS,
            Credentials::Session(&cookie),
            Some(
                json!({"requestId": scope, "name": scope, "scopes": [scope], "expiresOn": expiry}),
            ),
        )
        .await;
        assert_eq!(created.status, StatusCode::OK, "{scope}: {}", created.text);
        let value = created.body["value"].as_str().unwrap().to_owned();
        for (required, method, path) in &routes {
            if scope != required {
                let denied =
                    send(&app, method.clone(), path, Credentials::Token(&value), None).await;
                assert_eq!(denied.status, StatusCode::FORBIDDEN, "{scope} on {path}");
                assert_eq!(denied.error(), "scope_not_granted");
            }
        }
        if *scope != "read_records" {
            let denied = send(
                &app,
                Method::GET,
                "/api/v1/frameworks",
                Credentials::Token(&value),
                None,
            )
            .await;
            assert_eq!(denied.status, StatusCode::FORBIDDEN);
            assert_eq!(denied.error(), "scope_not_granted");
        }
        values.push(value);
    }
    let mixed = send(
        &app,
        Method::POST,
        TOKENS,
        Credentials::Session(&cookie),
        Some(json!({
            "requestId": "mixed", "name": "mixed", "scopes": ["scim", "read_records"],
            "expiresOn": expiry
        })),
    )
    .await;
    assert_eq!(mixed.status, StatusCode::BAD_REQUEST);
    let read = Credentials::Token(&values[0]);
    let page = send(&app, Method::GET, routes[0].2, read, None).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.text);
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events a JOIN api_tokens t
         ON a.workspace_id=t.workspace_id AND a.api_token_id=t.id
         WHERE a.workspace_id=$1 AND a.kind='api_token_records_read' AND t.name='read_records'",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(count, 1);
    let created = send(
        &app,
        Method::POST,
        "/api/controls",
        Credentials::Session(&cookie),
        Some(json!({
            "workspaceId": workspace, "memberId": "admin", "requestId": "create-control",
            "title": "Access", "objective": "Review access", "scope": "Production",
            "ownerMemberId": "admin", "applicability": "applicable", "nextReviewOn": "2030-03-01"
        })),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.text);
    let id = created.body["control"]["id"].as_str().unwrap();
    let path = format!("/api/v1/records?kind=controls&id={id}");
    let detail = send(&app, Method::GET, &path, read, None).await;
    assert_eq!(detail.status, StatusCode::OK, "{}", detail.text);
    let evidence = json!({
        "controlId": id, "requestId": "access-review", "expectedRevision": 1,
        "title": "Access review", "evidenceOn": "2026-01-01", "documentReference": "ref-1"
    });
    let submit = Credentials::Token(&values[1]);
    let saved = send(
        &app,
        Method::POST,
        routes[1].2,
        submit,
        Some(evidence.clone()),
    )
    .await;
    assert_eq!(saved.status, StatusCode::CREATED, "{}", saved.text);
    let replay = send(&app, Method::POST, routes[1].2, submit, Some(evidence)).await;
    assert_eq!(replay.status, StatusCode::OK, "{}", replay.text);
    assert_eq!(saved.body["evidence"]["id"], replay.body["evidence"]["id"]);
    let other = access::random_token().unwrap();
    let other_cookie = manager(&pool, &app, &other).await;
    let foreign = send(&app, Method::POST, TOKENS, Credentials::Session(&other_cookie),
        Some(json!({"name":"foreign", "requestId":"foreign", "scopes":["read_records"], "expiresOn":expiry}))).await;
    let other_token = Credentials::Token(foreign.body["value"].as_str().unwrap());
    let hidden = send(&app, Method::GET, &path, other_token, None).await;
    let missing = send(
        &app,
        Method::GET,
        "/api/v1/records?kind=controls&id=9223372036854775807",
        other_token,
        None,
    )
    .await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND);
    assert_eq!(hidden.text, missing.text);
    // What the check of infrastructure code sends replaces the earlier report of the same plan alone,
    // and no other workspace reads it.
    let sender = Credentials::Token(values.last().unwrap());
    let report = |plan: &str, run: i64, tests: &[&str]| {
        let results = tests.iter().map(|test| {
            json!({"test": test, "result": "failed", "isNew": true, "isExcepted": false,
                   "resources": ["aws_db_instance.main"], "resourceCount": 2})
        });
        json!({"url": "https://github.com/acme/infra/pull/7", "plan": plan, "run": run,
               "results": results.collect::<Vec<_>>()})
    };
    let (public, backups) = ("aws-rds-not-public", "aws-rds-backups-enabled");
    for (body, stored) in [
        (report("production", 20, &[public, backups]), true),
        (report("staging", 20, &[public]), true),
        // An earlier run that ends later, then a later one with nothing left to say on the backups.
        (report("production", 19, &[backups]), false),
        (report("production", 21, &[public]), true),
    ] {
        let sent = send(
            &app,
            Method::POST,
            "/api/v1/code-check-results",
            sender,
            Some(body),
        )
        .await;
        assert_eq!(sent.status, StatusCode::OK, "{}", sent.text);
        assert_eq!(sent.body["stored"], stored);
    }
    let mut script = report("production", 22, &[public]);
    script["url"] = "javascript://github.com/acme/infra/pull/7".into();
    for body in [script, report("production", 22, &["unknown"])] {
        let refused = send(
            &app,
            Method::POST,
            "/api/v1/code-check-results",
            sender,
            Some(body),
        )
        .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.text);
    }
    for (cookie, test, plans) in [
        (&cookie, public, json!(["production", "staging"])),
        (&cookie, backups, json!([])),
        (&other_cookie, public, json!([])),
    ] {
        let path = format!("/api/test-catalog/{test}");
        let page = send(&app, Method::GET, &path, Credentials::Session(cookie), None).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.text);
        let checks = page.body["codeChecks"].as_array().unwrap();
        let read: Vec<_> = checks.iter().map(|check| check["plan"].clone()).collect();
        assert_eq!(json!(read), plans, "{test}");
        assert_eq!(page.body["runs"], json!([]));
    }
    let audit_id = "d71a3302-e213-489c-af6d-4260d53f401a";
    let hidden = send(
        &app,
        Method::POST,
        routes[3].2,
        Credentials::Token(&values[3]),
        Some(json!({"engagementId": audit_id})),
    )
    .await;
    assert_eq!(hidden.status, StatusCode::NOT_FOUND, "{}", hidden.text);
    let sibling = send(
        &app,
        Method::GET,
        "/api/v1/records?kind=audits&id=reviewers",
        read,
        None,
    )
    .await;
    assert_eq!(sibling.status, StatusCode::BAD_REQUEST);
    // A refused write names the field to correct and never repeats what was sent.
    let control = json!({
        "title": "Access", "objective": "Review access", "scope": "Production",
        "ownerMemberId": "admin", "applicability": "applicable", "nextReviewOn": "2030-03-01"
    });
    let vendor = json!({
        "name": "Hosting", "service": "Static hosting", "ownerMemberId": "admin",
        "country": "US", "dataShared": "none", "processingRole": "none"
    });
    let risk = json!({
        "title": "Restore", "riskStatement": "Backups may fail", "ownerMemberId": "admin"
    });
    let evidence = json!({
        "controlId": id, "requestId": "refused", "expectedRevision": 1, "title": "Access review",
        "evidenceOn": "2026-01-01", "documentReference": "ref-2"
    });
    let run = json!({"connector": "github"});
    let task = json!({
        "title": "Review", "ownerMemberId": "admin", "dueOn": "2099-01-01", "repeat": "none"
    });
    for (scope, valid, key, value, field, problem) in [
        (
            "create_evidence",
            &evidence,
            "coversFrom",
            Some(json!("s3cret")),
            "coversFrom",
            "invalid",
        ),
        (
            "create_evidence",
            &evidence,
            "coversFrom",
            Some(json!("2026-01-01")),
            "coversTo",
            "missing",
        ),
        (
            "create_evidence",
            &evidence,
            "title",
            Some(json!("a".repeat(5000))),
            "title",
            "invalid",
        ),
        (
            "create_evidence",
            &evidence,
            "documentDigest",
            Some(json!("s3cret")),
            "documentDigest",
            "invalid",
        ),
        (
            "run_connector_check",
            &run,
            "connector",
            Some(json!("s3cret")),
            "connector",
            "invalid",
        ),
        (
            "run_connector_check",
            &run,
            "connector",
            Some(json!(7)),
            "connector",
            "invalid",
        ),
        (
            "write_controls",
            &control,
            "title",
            None,
            "title",
            "missing",
        ),
        (
            "write_controls",
            &control,
            "secretField",
            Some(json!("s3cret")),
            "secretField",
            "unknown",
        ),
        (
            "write_controls",
            &control,
            "applicability",
            Some(json!("s3cret")),
            "applicability",
            "invalid",
        ),
        (
            "write_controls",
            &control,
            "nextReviewOn",
            Some(json!("s3cret")),
            "nextReviewOn",
            "invalid",
        ),
        (
            "write_controls",
            &control,
            "evidenceInterval",
            Some(json!("monthly")),
            "evidenceInterval",
            "invalid",
        ),
        (
            "write_risks",
            &risk,
            "impactScore",
            Some(json!(9)),
            "impactScore",
            "invalid",
        ),
        (
            "write_risks",
            &risk,
            "impact",
            Some(json!("s3cret")),
            "impact",
            "invalid",
        ),
        (
            "write_risks",
            &risk,
            "treatment",
            Some(json!({"strategy": "accept"})),
            "treatment.rationale",
            "missing",
        ),
        (
            "write_risks",
            &risk,
            "treatment",
            Some(json!({"strategy": "s3cret", "rationale": "R"})),
            "treatment.strategy",
            "invalid",
        ),
        (
            "write_vendors",
            &vendor,
            "website",
            Some(json!("http://s3cret")),
            "website",
            "invalid",
        ),
        (
            "write_vendors",
            &vendor,
            "dataShared",
            Some(json!("s3cret")),
            "dataShared",
            "invalid",
        ),
        (
            "write_vendors",
            &vendor,
            "dpaReference",
            Some(json!("s3cret")),
            "dpaSignedOn",
            "missing",
        ),
        (
            "write_vendors",
            &vendor,
            "risk",
            Some(json!({"inherent": "s3cret"})),
            "risk.inherent",
            "invalid",
        ),
        (
            "write_vendors",
            &vendor,
            "risk",
            Some(json!({"inherentScores": {"likelihood": 3, "impact": 9}})),
            "risk.inherentScores.impact",
            "invalid",
        ),
        (
            "write_tasks",
            &task,
            "dueOn",
            Some(json!("+12030-01-01")),
            "dueOn",
            "invalid",
        ),
    ] {
        let at = routes.iter().position(|route| route.0 == scope).unwrap();
        let mut body = valid.clone();
        match value {
            Some(value) => body[key] = value,
            None => {
                body.as_object_mut().unwrap().remove(key);
            }
        }
        let refused = send_with_key(
            &app,
            Method::POST,
            routes[at].2,
            Credentials::Token(&values[at]),
            Some(body),
            Some("names-the-field"),
        )
        .await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{field}");
        assert_eq!(
            refused.body,
            json!({"error": "invalid_request", "field": field, "problem": problem})
        );
    }
    let at = routes
        .iter()
        .position(|route| route.0 == "create_evidence")
        .unwrap();
    let mut large = evidence.clone();
    large["title"] = json!("a".repeat(open_compliance_core::limits::BODY_LIMIT_8K));
    let token = Credentials::Token(&values[at]);
    let refused = send(&app, Method::POST, routes[at].2, token, Some(large)).await;
    assert_eq!(refused.status, StatusCode::PAYLOAD_TOO_LARGE);
    // A control's manual evidence reads through the token, and only in its own workspace.
    let evidence_path = format!("/api/v1/records?kind=evidence&controlId={id}");
    let listed = send(&app, Method::GET, &evidence_path, read, None).await;
    assert_eq!(listed.status, StatusCode::OK, "{}", listed.text);
    assert_eq!(listed.body["evidence"].as_array().map(Vec::len), Some(1));
    let foreign_list = send(&app, Method::GET, &evidence_path, other_token, None).await;
    assert_eq!(foreign_list.status, StatusCode::NOT_FOUND);
    for path in [
        "/api/v1/records?kind=evidence",
        "/api/v1/records?kind=documents&controlId=1",
        "/api/v1/records?kind=tasks&after=1",
        "/api/v1/records?kind=controls&scope=everyone",
    ] {
        let refused = send(&app, Method::GET, path, read, None).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{path}");
    }
    let _ = sign_in(&pool, &app, &other, "foreign-owner").await;
    record_writes::exercise(
        &pool,
        &app,
        &workspace,
        &cookie,
        &other_cookie,
        &values[6..],
        &expiry,
    )
    .await;
    let list = send(&app, Method::GET, "/api/v1/frameworks", read, None).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.text);
    let rows = list.body["frameworks"].as_array().unwrap();
    assert!(!list.text.contains("aicpa-soc2-"));
    assert_eq!(rows.iter().filter(|p| p["id"] == "aicpa-soc2").count(), 1);
    let soc = rows.iter().find(|p| p["id"] == "aicpa-soc2").unwrap();
    assert_eq!(soc["enabled"], true);
    assert!(soc["coverage"]["noControl"].as_i64().unwrap() > 0);
    assert_eq!(soc["checks"]["passed"], 0);
    assert!(soc.get("readiness").is_none());
    assert!(list.body.get("access").is_none());
    assert!(
        !send(&app, Method::GET, "/api/v1/frameworks", other_token, None)
            .await
            .text
            .contains("internal-ops")
    );
    // Keep administration but remove program management. Exports must stop immediately.
    sqlx::query(
        "WITH added AS (
            INSERT INTO workspace_custom_roles (workspace_id, name, grants)
            VALUES ($1, 'Administration only', $2) RETURNING id
         )
         UPDATE workspace_members SET custom_role_id=(SELECT id FROM added),
            presets=ARRAY['contributor']::member_preset[] WHERE workspace_id=$1 AND member_id='admin'",
    )
    .bind(&workspace)
    .bind(json!([{"capability":"workspace_administration","reach":"workspace"}]))
    .execute(&pool)
    .await
    .unwrap();
    let denied = send(
        &app,
        Method::POST,
        routes[3].2,
        Credentials::Token(&values[3]),
        Some(json!({"engagementId":"1"})),
    )
    .await;
    assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
    for ((scope, method, path), token) in routes[6..].iter().zip(&values[6..]) {
        for service in [true, false] {
            let input = json!({
                "name":scope, "serviceAccount":service, "requestId":format!("{scope}-{service}"),
                "expiresOn":expiry, "scopes":[scope]
            });
            let denied = send(
                &app,
                Method::POST,
                TOKENS,
                Credentials::Session(&cookie),
                Some(input),
            )
            .await;
            assert_eq!(
                denied.status,
                StatusCode::FORBIDDEN,
                "{scope}: {}",
                denied.text
            );
        }
        let denied = send(&app, method.clone(), path, Credentials::Token(token), None).await;
        assert_eq!(denied.status, StatusCode::UNAUTHORIZED);
    }
    let status = send(
        &app,
        Method::GET,
        STATUS,
        Credentials::Token(&values[4]),
        None,
    )
    .await;
    assert_eq!(status.status, StatusCode::OK);
    sqlx::query("UPDATE workspace_members SET custom_role_id=NULL, presets=ARRAY['contributor']::member_preset[] WHERE workspace_id=$1 AND member_id='admin'")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    for ((_, method, path), value) in routes.iter().zip(&values) {
        let denied = send(&app, method.clone(), path, Credentials::Token(value), None).await;
        assert_eq!(denied.status, StatusCode::UNAUTHORIZED, "{path}");
    }
}

mod record_writes;
mod scim;

/// A list or connection saved over one that someone changed since it was read is refused, and what they saved stays.
async fn newer_lists_stay(pool: &PgPool, app: &Router, w: &str, admin: &str, origin: &str) {
    const ORIGINS: &str = "/api/workspace/frame-origins";
    const AREAS: &str = "/api/workspace/areas";
    const SLACK: &str = "/api/task-sync-settings/slack";
    let read_at = "2026-01-05T09:00:00.123456Z";
    sqlx::query(
        "INSERT INTO task_sync_settings(workspace_id, provider, sealed_secret, team, users,
                updated_by_member_id, updated_at)
         VALUES ($1, 'slack', 'sealed', 'T1', '{}', 'admin', $2::timestamptz)",
    )
    .bind(w)
    .bind(read_at)
    .execute(pool)
    .await
    .unwrap();
    let slack = |read: Value| json!({"team":"T2","users":[],"expectedUpdatedAt":read});
    for (path, body, expected) in [
        (
            ORIGINS,
            json!({"origins":["https://other.example.org"],"expectedOrigins":[]}),
            StatusCode::CONFLICT,
        ),
        // Clearing the list blocks every site: never over a site that was added since it was read.
        (
            ORIGINS,
            json!({"origins":[],"expectedOrigins":["https://other.example.org"]}),
            StatusCode::CONFLICT,
        ),
        // A save that went through is repeated without a refusal.
        (
            ORIGINS,
            json!({"origins":[origin],"expectedOrigins":[]}),
            StatusCode::OK,
        ),
        (
            AREAS,
            json!({"hidden":["governance"],"expectedHidden":[]}),
            StatusCode::OK,
        ),
        (
            AREAS,
            json!({"hidden":["privacy"],"expectedHidden":[]}),
            StatusCode::CONFLICT,
        ),
        (SLACK, slack(Value::Null), StatusCode::CONFLICT),
        (
            SLACK,
            slack(json!("2026-01-05T08:00:00Z")),
            StatusCode::CONFLICT,
        ),
        // The time that was read passes this check; the seeded secret cannot be opened, so the save stops at the next.
        (SLACK, slack(json!(read_at)), StatusCode::BAD_REQUEST),
    ] {
        let answer = send(
            app,
            Method::PUT,
            path,
            Credentials::Session(admin),
            Some(body.clone()),
        )
        .await;
        assert_eq!(answer.status, expected, "{path} {body}: {}", answer.body);
        if expected == StatusCode::CONFLICT {
            assert_eq!(answer.body["error"], "revision_changed", "{path} {body}");
        }
    }
    let kept: (Vec<String>, Vec<String>, String) = sqlx::query_as(
        "SELECT w.frame_origins, w.hidden_areas, s.team FROM workspaces w
         JOIN task_sync_settings s ON s.workspace_id = w.id WHERE w.id = $1",
    )
    .bind(w)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(
        kept,
        (vec![origin.into()], vec!["governance".into()], "T1".into())
    );
    // Activity names the area that was switched, and the refused save left none.
    let page = send(
        app,
        Method::GET,
        "/api/workspace/activity?kind=workspace_areas_changed",
        Credentials::Session(admin),
        None,
    )
    .await;
    let changes: Vec<_> = page.body["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["kind"] == "workspace_areas_changed")
        .map(|event| event["areasChange"].clone())
        .collect();
    assert_eq!(changes, [json!({"hidden":["governance"],"shown":[]})]);
}

async fn embedded_sign_in(pool: &PgPool, app: &Router, w: &str, admin: &str) {
    const SETTINGS: &str = "/api/workspace/frame-origins";
    const ISSUE: &str = "/api/v1/embed-links";
    const REDEEM: &str = "/api/v1/embed-links/redeem";
    let origin = "https://portal.example.org";
    let query = format!("workspace={w}&origin={origin}");
    let start = format!("/api/embed/start?{query}");
    let finish = format!("/api/embed/finish?{query}");
    let denied = send(app, Method::GET, &start, Credentials::None, None).await;
    assert_eq!(denied.headers[header::X_FRAME_OPTIONS], "DENY");
    for bad in [
        "http://portal.example.org",
        "https://*.example.org",
        "https://example.org/x",
        "https://example.org/",
        "https://a@b",
        "https://example.org;",
        "https://example.org?x",
    ] {
        assert_eq!(
            send(
                app,
                Method::PUT,
                SETTINGS,
                Credentials::Session(admin),
                Some(json!({"origins":[bad]}))
            )
            .await
            .status,
            StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        send(
            app,
            Method::PUT,
            SETTINGS,
            Credentials::Session(admin),
            Some(json!({"origins":[origin]}))
        )
        .await
        .status,
        StatusCode::OK
    );
    newer_lists_stay(pool, app, w, admin, origin).await;
    let expiry = register(app, admin).await.body["expiry"]["defaultExpiresOn"].clone();
    let created=send(app,Method::POST,TOKENS,Credentials::Session(admin),Some(json!({"serviceAccount":true,"requestId":"embed-token","name":"Portal","scopes":["embed_sign_in"],"expiresOn":expiry}))).await;
    assert_eq!(created.status, StatusCode::OK);
    let token = created.body["value"].as_str().unwrap();
    let browser = send(app, Method::GET, &start, Credentials::None, None).await;
    assert!(!browser.headers.contains_key(header::X_FRAME_OPTIONS));
    assert!(
        browser.headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("frame-ancestors https://portal.example.org;")
    );
    let proof = browser.headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let challenge = browser
        .text
        .split("data-challenge=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap();
    let other = access::random_token().unwrap();
    let foreign = sign_in(pool, app, &other, "foreign").await;
    let mut missing = None;
    for target in ["foreign", "missing"] {
        let answer = send(
            app,
            Method::POST,
            ISSUE,
            Credentials::Token(token),
            Some(json!({"memberId":target,"challenge":challenge,"origin":origin})),
        )
        .await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND);
        assert_eq!(missing.get_or_insert(answer.text.clone()), &answer.text);
    }
    crate::members::codes::issue_code(pool, w, "reader", Role::Tester, None)
        .await
        .unwrap();
    let issue = |challenge: &str| {
        send(
            app,
            Method::POST,
            ISSUE,
            Credentials::Token(token),
            Some(json!({"memberId":"reader","challenge":challenge,"origin":origin})),
        )
    };
    let expired = issue(&access::random_token().unwrap()).await;
    assert_eq!(expired.status, StatusCode::OK);
    sqlx::query(
        "UPDATE embed_links SET expires_at=now()-interval '1 second' WHERE workspace_id=$1",
    )
    .bind(w)
    .execute(pool)
    .await
    .unwrap();
    let redeem = |body: Value| {
        send(
            app,
            Method::POST,
            REDEEM,
            Credentials::Token(token),
            Some(body),
        )
    };
    let refusal = redeem(expired.body).await;
    assert_eq!(refusal.status, StatusCode::NOT_FOUND);
    assert_eq!(
        redeem(json!({"secret":access::random_token().unwrap()}))
            .await
            .text,
        refusal.text
    );
    let link = issue(challenge).await;
    assert_eq!(link.status, StatusCode::OK);
    assert!(!stored(pool, w, link.body["secret"].as_str().unwrap()).await);
    let foreign_token = send(app, Method::POST, TOKENS, Credentials::Session(&foreign),
        Some(json!({"requestId":"other-portal","name":"Other portal","scopes":["embed_sign_in"],"expiresOn":expiry}))).await;
    let wrong_token = send(
        app,
        Method::POST,
        REDEEM,
        Credentials::Token(foreign_token.body["value"].as_str().unwrap()),
        Some(link.body.clone()),
    )
    .await;
    assert_eq!(wrong_token.status, StatusCode::NOT_FOUND);
    assert_eq!(wrong_token.text, refusal.text);
    let (a, b) = tokio::join!(redeem(link.body.clone()), redeem(link.body));
    let (ok, replay) = if a.status.is_success() {
        (a, b)
    } else {
        (b, a)
    };
    assert_eq!(ok.status, StatusCode::NO_CONTENT);
    assert_eq!(replay.status, StatusCode::NOT_FOUND);
    assert_eq!(replay.text, refusal.text);
    assert_eq!(
        send(app, Method::POST, &finish, Credentials::None, None)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let other_browser = send(app, Method::GET, &start, Credentials::None, None).await;
    let unrelated = other_browser.headers[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    let mut locked = pool.begin().await.unwrap();
    access::lock_workspace(&mut locked, w).await.unwrap();
    let waiting = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        send(
            app,
            Method::POST,
            &finish,
            Credentials::Session(unrelated),
            None,
        ),
    )
    .await
    .unwrap();
    assert_eq!(waiting.status, StatusCode::ACCEPTED);
    assert!(!waiting.headers.contains_key(header::SET_COOKIE));
    locked.rollback().await.unwrap();
    let answer = send(
        app,
        Method::POST,
        &finish,
        Credentials::Session(proof),
        None,
    )
    .await;
    assert_eq!(answer.status, StatusCode::NO_CONTENT);
    let repeated = send(
        app,
        Method::POST,
        &finish,
        Credentials::Session(proof),
        None,
    )
    .await;
    assert_eq!(repeated.status, StatusCode::ACCEPTED);
    assert!(!repeated.headers.contains_key(header::SET_COOKIE));
    let cookie = answer.headers[header::SET_COOKIE].to_str().unwrap();
    for flag in ["HttpOnly", "Secure", "SameSite=None", "Partitioned"] {
        assert!(cookie.contains(flag))
    }
    let cookie = cookie.split(';').next().unwrap();
    let dist = tempfile::tempdir().unwrap();
    std::fs::write(dist.path().join("index.html"), "<!doctype html>").unwrap();
    let pages = crate::app(state(pool, false), dist.path());
    let page = send(
        &pages,
        Method::GET,
        "/controls?embed=1",
        Credentials::Session(cookie),
        None,
    )
    .await;
    assert_eq!(page.status, StatusCode::OK);
    assert!(!page.headers.contains_key(header::X_FRAME_OPTIONS));
    assert!(
        page.headers[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .contains("frame-ancestors https://portal.example.org;")
    );
    for (path, session) in [
        ("/controls?embed=1", admin),
        ("/controls", cookie),
        ("/?embed=1&signIn=1", cookie),
        ("/settings?embed=1", cookie),
        ("/api/oidc/callback?embed=1", cookie),
        ("/api/missing?embed=1", cookie),
    ] {
        let denied = send(
            &pages,
            Method::GET,
            path,
            Credentials::Session(session),
            None,
        )
        .await;
        assert_eq!(denied.headers[header::X_FRAME_OPTIONS], "DENY", "{path}");
        assert!(
            denied.headers[header::CONTENT_SECURITY_POLICY]
                .to_str()
                .unwrap()
                .contains("frame-ancestors 'none'")
        );
    }
    let current = send(
        app,
        Method::GET,
        "/api/session",
        Credentials::Session(cookie),
        None,
    )
    .await;
    assert_eq!(current.body["role"], "tester");
    assert_eq!(current.body["embeddedOrigin"], origin);
    let enabled = send(
        app,
        Method::PUT,
        "/api/ai-assistant",
        Credentials::Session(admin),
        Some(json!({"enabled":true})),
    )
    .await;
    assert_eq!(enabled.status, StatusCode::OK);
    for (path, body) in [
        (
            "/api/ai-assistant/tokens",
            json!({"requestId":"embedded-token","name":"Assistant","expiresOn":expiry}),
        ),
        ("/api/oauth/authorize", json!({"decision":"allow"})),
    ] {
        let denied = send(
            app,
            Method::POST,
            path,
            Credentials::Session(cookie),
            Some(body),
        )
        .await;
        assert_eq!(denied.status, crate::route_guard::WRONG_ROLE, "{path}");
        assert_eq!(denied.error(), "role_not_allowed");
    }
    // Renaming an embedded cookie must not turn delegated access into direct access.
    let (_, embedded_value) = cookie.split_once('=').unwrap();
    let disguised = format!("oc_loopback_session={embedded_value}");
    let refused = send(
        app,
        Method::GET,
        "/api/session",
        Credentials::Session(&disguised),
        None,
    )
    .await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
    let both = format!("{admin}; {cookie}");
    let direct = send(
        app,
        Method::GET,
        "/api/session",
        Credentials::Session(&both),
        None,
    )
    .await;
    assert_eq!(direct.body["memberId"], "admin");
    for (cookies, expected) in [
        (&both[..], StatusCode::OK),
        (admin, StatusCode::UNAUTHORIZED),
    ] {
        let req = Request::get("/api/session")
            .header(header::COOKIE, cookies)
            .header("x-oc-embedded", "1")
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), expected);
        if expected == StatusCode::OK {
            let bytes = to_bytes(res.into_body(), 65536).await.unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&bytes).unwrap()["memberId"],
                "reader"
            );
        }
    }
    let actions: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT kind FROM access_events WHERE workspace_id=$1
       AND member_id='reader' AND api_token_id=$2 AND actor_member_id='service:' || api_token_id AND embedded_origin=$3
       AND kind IN ('embed_link_issued','embed_link_redeemed','signed_in') ORDER BY kind",
    )
    .bind(w)
    .bind(
        created.body["token"]["id"]
            .as_str()
            .unwrap()
            .parse::<i64>()
            .unwrap(),
    )
    .bind(origin)
    .fetch_all(pool)
    .await
    .unwrap();
    assert_eq!(
        actions,
        ["embed_link_issued", "embed_link_redeemed", "signed_in"]
    );
    assert_eq!(
        send(
            app,
            Method::GET,
            SETTINGS,
            Credentials::Session(cookie),
            None
        )
        .await
        .status,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        send(
            app,
            Method::PUT,
            SETTINGS,
            Credentials::Session(admin),
            Some(json!({"origins":[]}))
        )
        .await
        .status,
        StatusCode::OK
    );
    assert_eq!(
        send(
            app,
            Method::GET,
            "/api/session",
            Credentials::Session(cookie),
            None
        )
        .await
        .status,
        StatusCode::UNAUTHORIZED
    );
    let count:i64=sqlx::query_scalar("SELECT count(*) FROM access_events WHERE workspace_id=$1 AND kind='embed_link_refused' AND api_token_id IS NOT NULL").bind(w).fetch_one(pool).await.unwrap();
    assert_eq!(count, 5);
    assert_eq!(sqlx::query_scalar::<_,i64>("SELECT count(*) FROM access_events WHERE workspace_id=$1 AND member_id='admin' AND kind='frame_origins_changed'").bind(w).fetch_one(pool).await.unwrap(),2);
    assert_eq!(
        send(
            app,
            Method::PUT,
            SETTINGS,
            Credentials::Session(admin),
            Some(json!({"origins":[origin]}))
        )
        .await
        .status,
        StatusCode::OK
    );
    let manager = "program-manager";
    crate::members::codes::issue_code(pool, w, manager, Role::Operator, None)
        .await
        .unwrap();
    sqlx::query("UPDATE workspace_members SET presets=$3 WHERE workspace_id=$1 AND member_id=$2")
        .bind(w)
        .bind(manager)
        .bind(&[Preset::ComplianceManager][..])
        .execute(pool)
        .await
        .unwrap();
    // A link signs nobody in who may do more than the administrator who made the key.
    let limited = "WITH added AS (
            INSERT INTO workspace_custom_roles (workspace_id, name, grants)
            VALUES ($1, 'Help desk', '[{\"capability\":\"workspace_administration\",\"reach\":\"workspace\"}]')
            RETURNING id
         )
         UPDATE workspace_members SET presets = '{contributor}', custom_role_id = (SELECT id FROM added)
         WHERE workspace_id = $1 AND member_id = 'admin'";
    let restored = "UPDATE workspace_members SET presets = '{administrator,compliance_manager}'
         WHERE workspace_id = $1 AND member_id = 'admin'";
    for (change, status) in [(limited, StatusCode::NOT_FOUND), (restored, StatusCode::OK)] {
        sqlx::query(change).bind(w).execute(pool).await.unwrap();
        let answer = send(
            app,
            Method::POST,
            ISSUE,
            Credentials::Token(token),
            Some(json!({"memberId":manager,"challenge":access::random_token().unwrap(),"origin":origin})),
        )
        .await;
        assert_eq!(answer.status, status, "{}", answer.text);
    }
    for case in [
        "expired",
        "suspended",
        "embedded-manager",
        "embedded-admin",
        "direct",
        "logout",
        "demoted",
        "revoked",
    ] {
        let browser = send(app, Method::GET, &start, Credentials::None, None).await;
        let proof = browser.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        let challenge = browser
            .text
            .split("data-challenge=\"")
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        let target = match case {
            "embedded-admin" => "admin",
            "embedded-manager" => manager,
            _ => "reader",
        };
        let issued = send(
            app,
            Method::POST,
            ISSUE,
            Credentials::Token(token),
            Some(json!({"memberId":target,"challenge":challenge,"origin":origin})),
        )
        .await;
        assert_eq!(issued.status, StatusCode::OK, "{case}");
        assert_eq!(redeem(issued.body).await.status, StatusCode::NO_CONTENT);
        if case == "suspended" {
            sqlx::query("UPDATE workspace_lifecycle SET suspended_at=now() WHERE workspace_id=$1")
                .bind(w)
                .execute(pool)
                .await
                .unwrap();
            let start_denied = send(app, Method::GET, &start, Credentials::None, None).await;
            assert_eq!(start_denied.status, StatusCode::NOT_FOUND);
            assert_eq!(start_denied.headers[header::X_FRAME_OPTIONS], "DENY");
            assert!(!start_denied.headers.contains_key(header::SET_COOKIE));
            assert_eq!(issue(challenge).await.status, StatusCode::UNAUTHORIZED);
            let paused = send(
                app,
                Method::POST,
                &finish,
                Credentials::Session(proof),
                None,
            )
            .await;
            assert_eq!(paused.status, StatusCode::ACCEPTED);
            assert!(!paused.headers.contains_key(header::SET_COOKIE));
            sqlx::query("UPDATE workspace_lifecycle SET suspended_at=NULL WHERE workspace_id=$1")
                .bind(w)
                .execute(pool)
                .await
                .unwrap();
        }
        if case == "expired" {
            sqlx::query(
                "UPDATE embed_links SET expires_at=now()-interval '1 second' WHERE challenge=$1",
            )
            .bind(challenge)
            .execute(pool)
            .await
            .unwrap();
        }
        let finished = send(
            app,
            Method::POST,
            &finish,
            Credentials::Session(proof),
            None,
        )
        .await;
        if matches!(case, "expired" | "suspended") {
            assert_eq!(finished.status, StatusCode::ACCEPTED);
            assert!(!finished.headers.contains_key(header::SET_COOKIE));
            continue;
        }
        assert_eq!(finished.status, StatusCode::NO_CONTENT);
        let session = finished.headers[header::SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap();
        assert_eq!(
            send(
                app,
                Method::GET,
                "/api/session",
                Credentials::Session(session),
                None
            )
            .await
            .status,
            StatusCode::OK
        );
        match case {
            "embedded-manager" => {
                // A delegated manager may create a record, but cannot issue a reviewer code
                // or grant access to documents, even before the request id is looked up.
                let user = Credentials::Session(session);
                let review = send(
                    app,
                    Method::GET,
                    "/api/checks/check-passed/review",
                    user,
                    None,
                )
                .await;
                assert_eq!(review.status, StatusCode::OK);
                let engagement = send(app,Method::POST,"/api/audit-engagements",user,Some(json!({
                    "workspaceId":w, "memberId":manager, "requestId":"embedded-audit", "title":"January sample",
                    "periodFrom":"2026-01-01", "periodUntil":"2026-02-01",
                    "accessStartsOn":"2026-01-01", "accessEndsOn":"2999-12-31",
                    "selections":[{"kind":"check","checkId":"check-passed","evidenceRevisionDigest":review.body["evidenceRevisionDigest"]}]
                }))).await;
                assert_eq!(
                    engagement.status,
                    StatusCode::CREATED,
                    "{}",
                    engagement.text
                );
                let id = engagement.body["id"].as_str().unwrap();
                let request = &access::random_token().unwrap()[..32];
                let actor = json!({"workspaceId":w,"memberId":manager});
                for (method, path, body) in [
                    (
                        Method::POST,
                        format!("/api/audit-engagements/{id}/reviewers"),
                        json!({
                            "workspaceId":w,"memberId":manager,"requestId":"embedded-invite","lead":false,
                            "person":{"kind":"new","newMemberId":"outside-reviewer","displayName":"Outside"}
                        }),
                    ),
                    (
                        Method::POST,
                        format!("/api/trust-center/access-requests/{request}/approve"),
                        actor.clone(),
                    ),
                    (
                        Method::POST,
                        format!("/api/trust-center/access-requests/{request}/link"),
                        actor.clone(),
                    ),
                    (
                        Method::POST,
                        "/api/trust-center/documents".to_owned(),
                        json!({
                            "workspaceId": w, "memberId": manager,
                            "requestId": "embedded-publish", "documentId": "1"
                        }),
                    ),
                    (
                        Method::PUT,
                        format!("/api/trust-center/documents/{request}"),
                        json!({
                            "workspaceId": w, "memberId": manager,
                            "publicTitle": "Updated title"
                        }),
                    ),
                    (
                        Method::POST,
                        format!("/api/trust-center/documents/{request}/withdraw"),
                        actor.clone(),
                    ),
                    (
                        Method::PUT,
                        "/api/trust-center/policies/1".to_owned(),
                        json!({
                            "workspaceId": w, "memberId": manager,
                            "revision": 1, "automaticUpdates": true
                        }),
                    ),
                    (
                        Method::POST,
                        "/api/trust-center/policies/1/withdraw".to_owned(),
                        actor,
                    ),
                    (
                        Method::PUT,
                        "/api/trust-center/settings".to_owned(),
                        json!({
                            "workspaceId": w,
                            "memberId": manager,
                            "subprocessorsEnabled": false,
                            "autoApproveDomains": ["partner.example.org"],
                            "ndaExempt": ["partner.example.org"]
                        }),
                    ),
                ] {
                    let denied = send(app, method, &path, user, Some(body)).await;
                    assert_eq!(denied.status, crate::route_guard::WRONG_ROLE, "{path}");
                    assert_eq!(denied.error(), "role_not_allowed");
                }
                assert!(!sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT FROM workspace_members WHERE workspace_id=$1 AND member_id='outside-reviewer')")
                    .bind(w).fetch_one(pool).await.unwrap());
                continue;
            }
            "embedded-admin" => {
                let hooks = webhook_app(pool);
                let destinations = "/api/notifications/destinations";
                let webhook = json!({"kind":"webhook","name":"Alerts","url":"https://hooks.example.org/alerts","events":["connector_health"]});
                let original = send(
                    &hooks,
                    Method::POST,
                    destinations,
                    Credentials::Session(admin),
                    Some(webhook.clone()),
                )
                .await;
                assert_eq!(original.status, StatusCode::CREATED);
                let id = original.body["destination"]["id"].as_str().unwrap();
                let destination = format!("{destinations}/{id}");
                for (method, path, body) in [
                    (Method::POST, destinations.to_owned(), Some(webhook)),
                    (
                        Method::PATCH,
                        destination.clone(),
                        Some(json!({"url":"https://hooks.example.org/changed"})),
                    ),
                    (
                        Method::POST,
                        format!("{destination}/rotate-secret"),
                        Some(json!({})),
                    ),
                    (Method::DELETE, destination, None),
                ] {
                    let denied =
                        send(&hooks, method, &path, Credentials::Session(session), body).await;
                    assert_eq!(denied.status, crate::route_guard::WRONG_ROLE, "{path}");
                    assert_eq!(denied.error(), "role_not_allowed");
                }
                // Pin all administrator writes, including connector settings and collection,
                // even if a future registration inadvertently drops the direct-only flag.
                let routes = crate::api_routes(&state(pool, false).access);
                for route in routes.declared().iter().filter(|route| {
                    crate::route_guard::writes(&route.method)
                        && route.requirement.admits() == Some(crate::route_guard::ADMINISTER)
                }) {
                    assert_eq!(
                        route.requirement,
                        Requirement::DirectMembers(crate::route_guard::ADMINISTER),
                        "{}",
                        route.path
                    );
                    let path = format!("/api{}", with_parameters(&route.path, "1"));
                    let denied = send(
                        app,
                        route.method.clone(),
                        &path,
                        Credentials::Session(session),
                        Some(json!({})),
                    )
                    .await;
                    match route.refusal_answer {
                        crate::route_guard::RefusalAnswer::Json => {
                            assert_eq!(denied.status, crate::route_guard::WRONG_ROLE, "{path}");
                            assert_eq!(denied.error(), "role_not_allowed", "{path}");
                        }
                        crate::route_guard::RefusalAnswer::Page => {
                            assert_eq!(denied.status, StatusCode::SEE_OTHER, "{path}");
                            assert!(
                                denied.headers[header::LOCATION]
                                    .to_str()
                                    .unwrap()
                                    .ends_with("role_not_allowed")
                            );
                        }
                    }
                }
                let minted = send(app,Method::POST,TOKENS,Credentials::Session(session),
                    Some(json!({"serviceAccount":true,"requestId":"minted","name":"Minted","scopes":["embed_sign_in"],"expiresOn":expiry}))).await;
                assert_eq!(minted.status, crate::route_guard::WRONG_ROLE);
                assert_eq!(minted.error(), "role_not_allowed");
                for (path, body) in [
                    (
                        "/api/members/reader/access-code",
                        json!({"workspaceId":w,"memberId":"admin","requestId":"reader-code"}),
                    ),
                    (
                        "/api/members",
                        json!({"workspaceId":w,"memberId":"admin","requestId":"new-member","displayName":"Guest","role":"tester"}),
                    ),
                    (
                        "/api/ai-assistant/tokens",
                        json!({"requestId":"assistant","name":"Assistant","expiresOn":expiry}),
                    ),
                    ("/api/oauth/authorize", json!({})),
                ] {
                    let denied = send(
                        app,
                        Method::POST,
                        path,
                        Credentials::Session(session),
                        Some(body),
                    )
                    .await;
                    assert_eq!(denied.status, crate::route_guard::WRONG_ROLE, "{path}");
                    assert_eq!(denied.error(), "role_not_allowed");
                }
                assert_eq!(
                    send(
                        app,
                        Method::GET,
                        SETTINGS,
                        Credentials::Session(session),
                        None
                    )
                    .await
                    .status,
                    StatusCode::OK
                );
                assert_eq!(
                    send(
                        app,
                        Method::PUT,
                        SETTINGS,
                        Credentials::Session(session),
                        Some(json!({"origins":[]}))
                    )
                    .await
                    .status,
                    StatusCode::FORBIDDEN
                );
                continue;
            }
            "direct" | "logout" => {
                let regular = sign_in(pool, app, &other, "foreign").await;
                let both = format!("{regular}; {session}");
                let response = if case == "logout" {
                    send(
                        app,
                        Method::DELETE,
                        "/api/session",
                        Credentials::Session(&both),
                        None,
                    )
                    .await
                } else {
                    let code = crate::members::codes::issue_code(
                        pool,
                        &other,
                        "another",
                        Role::Tester,
                        None,
                    )
                    .await
                    .unwrap();
                    send(
                        app,
                        Method::POST,
                        "/api/session",
                        Credentials::Session(&both),
                        Some(json!({"code":code})),
                    )
                    .await
                };
                assert_eq!(response.status, StatusCode::NO_CONTENT);
                let cookies: Vec<_> = response
                    .headers
                    .get_all(header::SET_COOKIE)
                    .iter()
                    .map(|v| v.to_str().unwrap())
                    .collect();
                assert!(cookies.iter().any(|v| v.starts_with("__Host-oc_embed=;")
                    && v.contains("Max-Age=0")
                    && v.contains("Partitioned")));
                if case == "logout" {
                    assert!(
                        cookies
                            .iter()
                            .any(|v| v.starts_with("oc_loopback_session=;")
                                && v.contains("Max-Age=0"))
                    );
                }
                assert_eq!(
                    send(
                        app,
                        Method::GET,
                        "/api/session",
                        Credentials::Session(&regular),
                        None
                    )
                    .await
                    .status,
                    StatusCode::UNAUTHORIZED
                );
            }
            "demoted" => {
                for preset in ["contributor", "administrator"] {
                    sqlx::query("UPDATE workspace_members SET presets=ARRAY[$2]::member_preset[] WHERE workspace_id=$1 AND member_id='admin'").bind(w).bind(preset).execute(pool).await.unwrap();
                }
            }
            "revoked" => {
                sqlx::query("UPDATE api_tokens SET revoked_at=now(),revoked_by_member_id='admin' WHERE workspace_id=$1 AND name='Portal'").bind(w).execute(pool).await.unwrap();
            }
            _ => unreachable!(),
        }
        assert_eq!(
            send(
                app,
                Method::GET,
                "/api/session",
                Credentials::Session(session),
                None
            )
            .await
            .status,
            StatusCode::UNAUTHORIZED,
            "{case}"
        );
    }
}

async fn webhook_token(app: &Router, cookie: &str, service: bool) -> String {
    let expires = register(app, cookie).await.body["expiry"]["defaultExpiresOn"].clone();
    let issued = send(
        app,
        Method::POST,
        TOKENS,
        Credentials::Session(cookie),
        Some(json!({
            "requestId":"webhook-subscriptions","name":"Subscriptions","expiresOn":expires,
            "scopes":["manage_webhooks"],"serviceAccount":service
        })),
    )
    .await;
    assert_eq!(issued.status, StatusCode::OK);
    issued.body["value"].as_str().unwrap().to_owned()
}

pub(crate) fn webhook_app(pool: &PgPool) -> Router {
    use crate::notifications::destinations::{DestinationTestHooks, NotificationSeal};
    app(pool, None)
        .layer(Extension(Arc::new(NotificationSeal::derive(&[42; 32]))))
        .layer(Extension(DestinationTestHooks {
            dns_lookup: Arc::new(|_, port| {
                Box::pin(async move {
                    Ok(vec![std::net::SocketAddr::new(
                        "93.184.216.34".parse().unwrap(),
                        port,
                    )])
                })
            }),
            forward_to: None,
        }))
}

pub(crate) const HOOKS: &str = "/api/v1/webhooks";
pub(crate) fn webhook_input() -> Value {
    json!({"name":"Events","url":"https://hooks.example/private-path","recordEvents":["task.completed"]})
}

async fn verify_webhook_scope(pool: &PgPool, admin: &str, workspace: &str) {
    let app = webhook_app(pool);
    let value = webhook_token(&app, admin, true).await;
    let capabilities: Value = sqlx::query_scalar(
        "SELECT s.capabilities FROM service_accounts s
         JOIN api_tokens t ON (t.workspace_id, t.id) = (s.workspace_id, s.id)
         WHERE s.workspace_id = $1 AND t.scopes = ARRAY['manage_webhooks']",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(capabilities, json!([]));
    let auth = Credentials::Token(&value);
    let other = sign_in(pool, &app, &access::random_token().unwrap(), "other").await;
    let personal = webhook_token(&app, &other, false).await;
    let foreign = Credentials::Token(&personal);
    for (bad, answer) in [
        (
            json!({"url":"http://127.0.0.1"}),
            json!({"error":"invalid_endpoint_url"}),
        ),
        (
            json!({"recordEvents":["s3cret"]}),
            json!({"error":"invalid_request","field":"recordEvents","problem":"invalid"}),
        ),
        (
            json!({"events":["failed_checks", 7]}),
            json!({"error":"invalid_request","field":"events[1]","problem":"invalid"}),
        ),
    ] {
        let mut body = webhook_input();
        body.as_object_mut()
            .unwrap()
            .extend(bad.as_object().unwrap().clone());
        let refused = send(&app, Method::POST, HOOKS, auth, Some(body)).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST);
        assert_eq!(refused.body, answer);
    }
    let slack = send(&app, Method::POST, "/api/notifications/destinations", Credentials::Session(admin),
        Some(json!({"kind":"slack","name":"Alerts","url":"https://hooks.slack.com/services/T1/B2/test","events":["failed_checks"]}))).await;
    assert_eq!(slack.status, StatusCode::CREATED);
    let slack_path = format!(
        "{HOOKS}/{}",
        slack.body["destination"]["id"].as_str().unwrap()
    );
    assert_eq!(
        send(&app, Method::GET, HOOKS, auth, None).await.body,
        json!([])
    );
    let mut subscription = webhook_input();
    subscription["recordEvents"] = json!([
        "task.completed",
        "check.result_changed",
        "audit.phase_changed"
    ]);
    let created = send(&app, Method::POST, HOOKS, auth, Some(subscription)).await;
    assert_eq!(created.status, StatusCode::CREATED);
    let secret = created.body["signingSecret"].as_str().unwrap();
    assert!(secret.starts_with("whsec_"));
    let path = format!(
        "{HOOKS}/{}",
        created.body["destination"]["id"].as_str().unwrap()
    );
    assert_eq!(
        send(&app, Method::GET, HOOKS, foreign, None).await.body,
        json!([])
    );
    for method in [Method::PUT, Method::DELETE] {
        let body = (method == Method::PUT).then(|| json!({"name":"Changed"}));
        let denied = send(&app, method.clone(), &path, foreign, body.clone()).await;
        let wrong_kind = send(&app, method.clone(), &slack_path, auth, body.clone()).await;
        let missing = send(
            &app,
            method,
            "/api/v1/webhooks/9223372036854775807",
            foreign,
            body,
        )
        .await;
        assert_eq!(denied.status, StatusCode::NOT_FOUND);
        assert_eq!(denied.text, missing.text);
        assert_eq!(wrong_kind.status, StatusCode::NOT_FOUND);
        assert_eq!(wrong_kind.text, missing.text);
    }
    for response in [
        send(&app, Method::GET, HOOKS, auth, None).await,
        send(
            &app,
            Method::PUT,
            &path,
            auth,
            Some(json!({"name":"Changed"})),
        )
        .await,
    ] {
        assert_eq!(response.status, StatusCode::OK);
        assert!(response.text.contains("task.completed"));
        assert!(!response.text.contains(secret) && !response.text.contains("private-path"));
    }
    let task:i64=sqlx::query_scalar("INSERT INTO ad_hoc_tasks (workspace_id,title,owner_member_id,due_on,repeat,created_by,request_id)
        VALUES ($1,'Sensitive title','admin',current_date,'none','admin','webhook-task') RETURNING id").bind(workspace).fetch_one(pool).await.unwrap();
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("UPDATE ad_hoc_tasks SET outcome='done',closed_by='admin',closed_at=now(),version=2 WHERE workspace_id=$1 AND id=$2")
        .bind(workspace).bind(task).execute(&mut *tx).await.unwrap();
    let query = "SELECT message FROM notification_deliveries WHERE workspace_id=$1 AND event='task.completed'";
    let stored: Value = sqlx::query_scalar(query)
        .bind(workspace)
        .fetch_one(&mut *tx)
        .await
        .unwrap();
    let msg: crate::notifications::message::Message = serde_json::from_value(stored).unwrap();
    let body: Value = serde_json::from_slice(&msg.webhook(ORIGIN, workspace, 42, None)).unwrap();
    assert_eq!(
        body,
        json!({"event":"task.completed","workspaceId":workspace,"deliveryId":42,"kind":"task","id":task.to_string(),"version":2,"link":format!("{ORIGIN}/my-work?peek=ad_hoc_task:{task}")})
    );
    tx.rollback().await.unwrap();
    assert!(
        sqlx::query(query)
            .bind(workspace)
            .fetch_optional(pool)
            .await
            .unwrap()
            .is_none()
    );
    // Every source writes its subject after the check. A repeat advances time,
    // a backfill cannot rewind it, and returning to an old result is a new version.
    for (day, result) in [
        (1, "passed"),
        (3, "passed"),
        (2, "failed"),
        (4, "insufficient_evidence"),
        (5, "passed"),
    ] {
        let mut tx = pool.begin().await.unwrap();
        let id = format!("run-{day}");
        sqlx::query("INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
            VALUES ($1,$2,'Private','Private','Private',date '2025-01-01' + $3::int,$4::text::check_status,'Private')")
            .bind(workspace).bind(&id).bind(day).bind(result).execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO connector_check_records
            (workspace_id,check_id,provider,rule_id,rule_version,target_id,target_name,coverage,coverage_reasons,record)
            VALUES ($1,$2,'github','github.change-approval','1','private','Private',
                CASE WHEN $3 THEN 'partial' ELSE 'complete' END,
                CASE WHEN $3 THEN ARRAY['pagination_gap'] ELSE '{}'::text[] END,
                '{\"run\":{\"requestedScope\":[\"private#7\"]}}')")
            .bind(workspace).bind(&id).bind(day == 4).execute(&mut *tx).await.unwrap();
        tx.commit().await.unwrap();
    }
    let delivery_query = "SELECT message FROM notification_deliveries
         WHERE workspace_id=$1 AND event='check.result_changed' ORDER BY id";
    let runs: Vec<Value> = sqlx::query_scalar(delivery_query)
        .bind(workspace)
        .fetch_all(pool)
        .await
        .unwrap();
    assert_eq!(runs.len(), 3);
    for (i, run) in runs.iter().enumerate() {
        assert_eq!(run["id"], runs[0]["id"]);
        assert_eq!(run["version"], i + 1);
        assert_eq!(
            run["result"],
            ["passed", "insufficient_evidence", "passed"][i]
        );
        assert!(!run.to_string().to_lowercase().contains("private"));
    }
    assert_eq!(runs[1]["coverage"], "partial");

    let audit: String = sqlx::query_scalar(
        "INSERT INTO audit_engagements
           (workspace_id,title,period_from,period_until,created_by_member_id,request_id,request_digest)
         VALUES ($1,'Private',current_date-2,current_date+2,'admin','webhook-plan',decode(repeat('a',64),'hex'))
         RETURNING id",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap();
    // The subscription alone does not authorize retention or engagement work.
    sqlx::query(
        "UPDATE workspace_members SET presets=$2 WHERE workspace_id=$1 AND member_id='admin'",
    )
    .bind(workspace)
    .bind(&[Preset::Administrator, Preset::ComplianceManager][..])
    .execute(pool)
    .await
    .unwrap();

    // Retiring the latest pass exposes the earlier insufficient result only
    // to live reads. Neither the webhook watermark nor its deliveries rewind.
    let watermark = "SELECT to_jsonb(h) FROM check_result_heads h
                     WHERE workspace_id=$1 AND check_id='run-5'";
    let before: Value = sqlx::query_scalar(watermark)
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap();
    sqlx::query("UPDATE checks SET retention_due_at=now() WHERE workspace_id=$1 AND id='run-5'")
        .bind(workspace)
        .execute(pool)
        .await
        .unwrap();
    let retired = send(
        &app,
        Method::POST,
        "/api/retention/run",
        Credentials::Session(admin),
        Some(
            json!({"workspaceId":workspace,"memberId":"admin","requestId":"retire-pass",
                    "evidenceClass":"connector_receipts"}),
        ),
    )
    .await;
    assert_eq!(retired.status, StatusCode::OK, "{}", retired.text);
    let live: String = sqlx::query_scalar(
        "SELECT check_id FROM live_connector_heads WHERE workspace_id=$1 AND target_id='private'",
    )
    .bind(workspace)
    .fetch_one(pool)
    .await
    .unwrap();
    assert_eq!(live, "run-4");
    let after: Value = sqlx::query_scalar(watermark)
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(before, after);
    let deliveries: Vec<Value> = sqlx::query_scalar(delivery_query)
        .bind(workspace)
        .fetch_all(pool)
        .await
        .unwrap();
    assert_eq!(deliveries, runs);

    let release = send(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{audit}/release"),
        Credentials::Session(admin),
        Some(json!({"workspaceId":workspace,"memberId":"admin"})),
    )
    .await;
    assert_eq!(release.status, StatusCode::OK, "{}", release.text);
    let changes = "SELECT message FROM notification_deliveries
        WHERE workspace_id=$1 AND event='audit.phase_changed' ORDER BY id";
    let first: Value = sqlx::query_scalar(changes)
        .bind(workspace)
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(first["phase"], "observation");
    // Simulate crossing the period boundary without another API write.
    sqlx::query(
        "UPDATE audit_engagements SET period_until=current_date WHERE workspace_id=$1 AND id=$2",
    )
    .bind(workspace)
    .bind(&audit)
    .execute(pool)
    .await
    .unwrap();
    use crate::audit_engagement::phases::reconcile;
    tokio::try_join!(reconcile(pool, workspace), reconcile(pool, workspace)).unwrap();
    let phases: Vec<Value> = sqlx::query_scalar(changes)
        .bind(workspace)
        .fetch_all(pool)
        .await
        .unwrap();
    assert_eq!(phases.len(), 2);
    assert_eq!(phases[0]["version"], 1);
    assert_eq!(phases[1]["version"], 2);
    assert_eq!(phases[1]["phase"], "evidence");
    assert_eq!(phases[1]["id"], audit);

    // Closing with unfinished work ends the live phase. A later period change
    // must not move a closed engagement back into observation.
    let actor = json!({"workspaceId":workspace,"memberId":"admin"});
    let done = send(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{audit}/complete"),
        Credentials::Session(admin),
        Some(actor.clone()),
    )
    .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.text);
    let closed: Vec<Value> = sqlx::query_scalar(changes)
        .bind(workspace)
        .fetch_all(pool)
        .await
        .unwrap();
    assert_eq!(closed.len(), 3);
    assert_eq!(closed[2]["version"], 3);
    assert_eq!(closed[2]["phase"], "none");
    sqlx::query(
        "UPDATE audit_engagements SET period_until=current_date+2 WHERE workspace_id=$1 AND id=$2",
    )
    .bind(workspace)
    .bind(&audit)
    .execute(pool)
    .await
    .unwrap();
    reconcile(pool, workspace).await.unwrap();
    let after: Vec<Value> = sqlx::query_scalar(changes)
        .bind(workspace)
        .fetch_all(pool)
        .await
        .unwrap();
    assert_eq!(after, closed);

    let mut reopen = actor.clone();
    reopen["reason"] = json!("Resume the review");
    for (action, input, phase, version) in [
        ("reopen", reopen, "observation", 4_usize),
        ("revoke", actor, "none", 5),
    ] {
        let response = send(
            &app,
            Method::POST,
            &format!("/api/audit-engagements/{audit}/{action}"),
            Credentials::Session(admin),
            Some(input),
        )
        .await;
        assert_eq!(response.status, StatusCode::OK, "{}", response.text);
        let events: Vec<Value> = sqlx::query_scalar(changes)
            .bind(workspace)
            .fetch_all(pool)
            .await
            .unwrap();
        assert_eq!(events.len(), version);
        assert_eq!(events[version - 1]["version"], version);
        assert_eq!(events[version - 1]["phase"], phase);
    }

    assert_eq!(
        send(&app, Method::DELETE, &path, auth, None).await.status,
        StatusCode::NO_CONTENT
    );
}

pub(crate) async fn webhook_writer(pool: &PgPool) -> (Router, String, String) {
    let app = webhook_app(pool);
    let workspace = access::random_token().unwrap();
    let cookie = sign_in(pool, &app, &workspace, "operator").await;
    let value = webhook_token(&app, &cookie, false).await;
    (app, workspace, value)
}
