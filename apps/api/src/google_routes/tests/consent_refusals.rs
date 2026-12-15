//! Browser consent refusal redirects and non-browser JSON preservation for
//! `POST /api/connectors/google-workspace/complete`, driven through the real router with real
//! session cookies against a deterministic loopback OAuth token endpoint and synthetic Google
//! Directory.

use std::{
    collections::HashMap,
    future::Future,
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Form, Json, Router,
    body::{Body, Bytes, to_bytes},
    extract::State,
    http::{HeaderMap, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::post,
};
use open_compliance_google_workspace::{Directory, oauth::OAuth};
use ring::digest::SHA256_OUTPUT_LEN;
use serde_json::{Value, json};
use sqlx::PgPool;
use tokio::{net::TcpListener, sync::oneshot};
use tower::ServiceExt;
use url::Url;

use super::{
    fake_google::{self, REFRESH, User},
    unattended::{BASE, Client, ORIGIN, Seen, sign_in},
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    google_routes::{Config, grant::TokenSeal},
    server_secret::EncryptionSecret,
};

const INVENTORY: &str = "/api/connectors/inventory/google_workspace";
const BROWSER_ACCEPT: &str = "text/html,application/xhtml+xml,*/*;q=0.8";
const MEMBER: &str = "owner";

struct TokenBarrier {
    entered: oneshot::Sender<()>,
    proceed: oneshot::Receiver<()>,
}

struct MockTokenState {
    directory: fake_google::Shared,
    calls: AtomicUsize,
    fail_exchange: AtomicBool,
    barrier: Mutex<Option<TokenBarrier>>,
}

async fn serve_token(state: Arc<MockTokenState>) -> String {
    let app = Router::new()
        .route("/token", post(mock_token))
        .with_state(state);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(axum::serve(listener, app).into_future());
    base
}

async fn mock_token(
    State(state): State<Arc<MockTokenState>>,
    Form(form): Form<HashMap<String, String>>,
) -> Response {
    assert_eq!(form["client_secret"], "fixture-client-secret");
    assert_eq!(form["grant_type"], "authorization_code");
    state.calls.fetch_add(1, Ordering::SeqCst);

    let barrier = state.barrier.lock().unwrap().take();
    if let Some(TokenBarrier { entered, proceed }) = barrier {
        let _ = entered.send(());
        let _ = proceed.await;
    }

    if state.fail_exchange.load(Ordering::SeqCst) {
        return (
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "invalid_grant"})),
        )
            .into_response();
    }

    let mut directory = state.directory.lock().unwrap();
    directory.consents += 1;
    let refresh = format!("{REFRESH}-{}", directory.consents);
    directory.valid_refresh = Some(refresh.clone());
    Json(json!({
        "access_token": "fixture-access",
        "token_type": "Bearer",
        "expires_in": 3599,
        "refresh_token": refresh,
        "scope": directory.consent_scopes.join(" "),
    }))
    .into_response()
}

struct CompleteResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

async fn send_complete_with_accepts(
    app: Router,
    cookie: String,
    consent_state: String,
    accepts: &[&str],
) -> CompleteResponse {
    let mut builder = Request::post(format!("{BASE}/complete"))
        .header(header::COOKIE, cookie)
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
    for accept in accepts {
        builder = builder.header(header::ACCEPT, *accept);
    }
    let response = app
        .oneshot(
            builder
                .body(Body::from(format!(
                    "state={consent_state}&code=consent-code"
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    CompleteResponse {
        status,
        headers,
        body,
    }
}

async fn send_complete(
    app: Router,
    cookie: String,
    consent_state: String,
    as_browser: bool,
) -> CompleteResponse {
    let accepts: &[&str] = if as_browser { &[BROWSER_ACCEPT] } else { &[] };
    send_complete_with_accepts(app, cookie, consent_state, accepts).await
}

async fn send_callback(app: Router, query: &str) -> CompleteResponse {
    let response = app
        .oneshot(
            Request::get(format!("{BASE}/callback{query}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), 1 << 20).await.unwrap();
    CompleteResponse {
        status,
        headers,
        body,
    }
}

fn assert_browser_refusal(response: &CompleteResponse, expected_reason: &str) {
    assert_eq!(
        response.status,
        StatusCode::SEE_OTHER,
        "expected 303 redirect for {expected_reason}, got {} with body: {}",
        response.status,
        String::from_utf8_lossy(&response.body),
    );
    assert_eq!(
        response
            .headers
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok()),
        Some(format!("/google-workspace?consentError={expected_reason}").as_str()),
    );
    assert_eq!(
        response
            .headers
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store"),
    );
    assert!(
        response.body.is_empty(),
        "expected empty redirect body, got: {}",
        String::from_utf8_lossy(&response.body),
    );
}

fn assert_json_refusal(
    response: &CompleteResponse,
    expected_status: StatusCode,
    expected_error: &str,
) {
    assert_eq!(
        response.status,
        expected_status,
        "expected {expected_status} JSON refusal ({expected_error}), got {} with body: {}",
        response.status,
        String::from_utf8_lossy(&response.body),
    );
    assert_eq!(
        response
            .headers
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-store"),
    );
    assert!(
        response.headers.get(header::LOCATION).is_none(),
        "non-browser refusal must not redirect: {:?}",
        response.headers.get(header::LOCATION),
    );
    let payload: Value = serde_json::from_slice(&response.body).unwrap_or_else(|err| {
        panic!(
            "expected JSON error body for {expected_error}, got {:?}: {err}",
            String::from_utf8_lossy(&response.body)
        )
    });
    assert_eq!(payload["error"], expected_error, "{payload}");
}

struct Harness {
    pool: PgPool,
    app: Router,
    client: Client,
    token: Arc<MockTokenState>,
    workspace: String,
    operator: String,
}

impl Harness {
    async fn new() -> Self {
        let pool = crate::test_support::connect_and_migrate_env(
            "OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL",
        )
        .await;
        let state = AppState {
            pool: pool.clone(),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            github: None,
            oidc: None,
            evidence_store: None,
        };
        let workspace = access::random_token().unwrap()[..32].to_owned();
        let directory = Arc::new(Mutex::new(fake_google::Directory {
            consent_scopes: fake_google::all_scopes(),
            ..Default::default()
        }));
        directory.lock().unwrap().add_admin("1001", User::default());
        let dir_base = fake_google::serve(directory.clone()).await;
        let token = Arc::new(MockTokenState {
            directory,
            calls: AtomicUsize::new(0),
            fail_exchange: AtomicBool::new(false),
            barrier: Mutex::new(None),
        });
        let token_base = serve_token(token.clone()).await;
        let oauth = OAuth::new("fixture", &format!("{ORIGIN}{BASE}/callback"))
            .unwrap()
            .with_endpoints(
                &format!("{token_base}/token"),
                &format!("{dir_base}/revoke"),
            )
            .unwrap();
        let config = Arc::new(Config::synthetic(
            workspace.clone(),
            "/run/secrets/google_client_secret",
            oauth,
            Directory::with_endpoint(Url::parse(&format!("{dir_base}/")).unwrap())
                .unwrap()
                .with_backoff_unit(Duration::from_millis(1)),
            Some(TokenSeal::new(&EncryptionSecret::from_bytes(
                &[7; SHA256_OUTPUT_LEN],
            ))),
        ));
        let app = crate::app(state, Path::new("unused")).layer(axum::Extension(config));
        let operator = sign_in(&pool, &app, &workspace, MEMBER, Role::Operator).await;
        let client = Client {
            app: app.clone(),
            seen: Seen::default(),
        };
        Self {
            pool,
            app,
            client,
            token,
            workspace,
            operator,
        }
    }

    fn token_calls(&self) -> usize {
        self.token.calls.load(Ordering::SeqCst)
    }

    fn set_fail_exchange(&self, fail: bool) {
        self.token.fail_exchange.store(fail, Ordering::SeqCst);
    }

    async fn complete_browser(&self, consent_state: &str) -> CompleteResponse {
        send_complete(
            self.app.clone(),
            self.operator.clone(),
            consent_state.to_owned(),
            true,
        )
        .await
    }

    async fn complete_non_browser(&self, consent_state: &str) -> CompleteResponse {
        send_complete(
            self.app.clone(),
            self.operator.clone(),
            consent_state.to_owned(),
            false,
        )
        .await
    }

    async fn complete_with_accepts(
        &self,
        consent_state: &str,
        accepts: &[&str],
    ) -> CompleteResponse {
        send_complete_with_accepts(
            self.app.clone(),
            self.operator.clone(),
            consent_state.to_owned(),
            accepts,
        )
        .await
    }

    async fn callback(&self, query: &str) -> CompleteResponse {
        send_callback(self.app.clone(), query).await
    }

    async fn pending_consent_count(&self) -> i64 {
        self.count(
            "SELECT count(*) FROM sessions
             WHERE workspace_id = $1 AND google_state_digest IS NOT NULL",
        )
        .await
    }

    /// Starts a consent, launches `POST /complete` paused deterministically inside the loopback
    /// `/token` handler (strictly after `consume` has committed and before post-exchange guards),
    /// runs `while_paused`, releases `/token`, and returns the completion response.
    async fn complete_paused_at_exchange<F, Fut>(
        &self,
        as_browser: bool,
        while_paused: F,
    ) -> CompleteResponse
    where
        F: FnOnce() -> Fut,
        Fut: Future<Output = ()>,
    {
        let consent_state = self.client.start_consent(&self.operator).await;
        let (entered_tx, entered_rx) = oneshot::channel();
        let (proceed_tx, proceed_rx) = oneshot::channel();
        *self.token.barrier.lock().unwrap() = Some(TokenBarrier {
            entered: entered_tx,
            proceed: proceed_rx,
        });

        let complete_task = tokio::spawn(send_complete(
            self.app.clone(),
            self.operator.clone(),
            consent_state,
            as_browser,
        ));

        tokio::time::timeout(Duration::from_secs(10), entered_rx)
            .await
            .expect("token exchange did not enter barrier in time")
            .expect("token barrier entered sender dropped");

        while_paused().await;

        proceed_tx
            .send(())
            .expect("token barrier proceed receiver dropped");

        tokio::time::timeout(Duration::from_secs(10), complete_task)
            .await
            .expect("complete request did not finish after releasing barrier")
            .expect("complete task panicked")
    }

    async fn expire_consent(&self) {
        let changed = sqlx::query(
            "UPDATE sessions
             SET google_consent_expires_at = statement_timestamp() - interval '1 minute'
             WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&self.workspace)
        .bind(MEMBER)
        .execute(&self.pool)
        .await
        .unwrap();
        assert_eq!(changed.rows_affected(), 1);
    }

    async fn count(&self, sql: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(&self.workspace)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    async fn assert_nothing_recorded(&self) {
        for (label, sql) in [
            (
                "google_directory_runs",
                "SELECT count(*) FROM google_directory_runs WHERE workspace_id = $1",
            ),
            (
                "google_workspace_grants",
                "SELECT count(*) FROM google_workspace_grants WHERE workspace_id = $1",
            ),
            (
                "checks",
                "SELECT count(*) FROM checks WHERE workspace_id = $1",
            ),
            (
                "google_admin_accounts",
                "SELECT count(*) FROM google_admin_accounts WHERE workspace_id = $1",
            ),
            (
                "consent/collection access_events",
                "SELECT count(*) FROM access_events
                 WHERE workspace_id = $1
                   AND kind IN ('google_workspace_consented', 'google_workspace_collected')",
            ),
        ] {
            assert_eq!(
                self.count(sql).await,
                0,
                "refused consent must store zero rows in {label}",
            );
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn expired_consent_redirects_browser_to_screen_without_calling_google_or_storing() {
    let h = Harness::new().await;
    let consent_state = h.client.start_consent(&h.operator).await;
    h.expire_consent().await;

    let response = h.complete_browser(&consent_state).await;
    assert_browser_refusal(&response, "invalid_google_consent");
    assert_eq!(h.token_calls(), 0);
    h.assert_nothing_recorded().await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn unknown_consent_state_redirects_browser_to_screen_without_calling_google_or_storing() {
    let h = Harness::new().await;
    let unknown_state = "a".repeat(64);

    let response = h.complete_browser(&unknown_state).await;
    assert_browser_refusal(&response, "invalid_google_consent");
    assert_eq!(h.token_calls(), 0);
    h.assert_nothing_recorded().await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn failed_code_exchange_redirects_browser_and_consumes_nonce() {
    let h = Harness::new().await;
    h.set_fail_exchange(true);
    let consent_state = h.client.start_consent(&h.operator).await;

    let first = h.complete_browser(&consent_state).await;
    assert_browser_refusal(&first, "google_exchange_failed");
    assert_eq!(h.token_calls(), 1);
    h.assert_nothing_recorded().await;

    // Even if Google's token endpoint succeeds now, the single-use nonce was already consumed.
    h.set_fail_exchange(false);
    let replay = h.complete_browser(&consent_state).await;
    assert_browser_refusal(&replay, "invalid_google_consent");
    assert_eq!(h.token_calls(), 1);
    h.assert_nothing_recorded().await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn role_changed_mid_exchange_redirects_browser_and_stores_nothing() {
    // 4a: operator demoted to reviewer while the code exchange is in flight.
    let demoted = Harness::new().await;
    let response = demoted
        .complete_paused_at_exchange(true, || async {
            let changed = sqlx::query(
                "UPDATE workspace_members
                 SET role = 'reviewer', presets = '{}'
                 WHERE workspace_id = $1 AND member_id = $2",
            )
            .bind(&demoted.workspace)
            .bind(MEMBER)
            .execute(&demoted.pool)
            .await
            .unwrap();
            assert_eq!(changed.rows_affected(), 1);
        })
        .await;
    assert_browser_refusal(&response, "google_role_not_allowed");
    assert_eq!(demoted.token_calls(), 1);
    demoted.assert_nothing_recorded().await;

    // 4b: operator loses the administrator preset while the code exchange is in flight.
    let narrowed = Harness::new().await;
    let response = narrowed
        .complete_paused_at_exchange(true, || async {
            let changed = sqlx::query(
                "UPDATE workspace_members
                 SET presets = ARRAY['contributor']::member_preset[]
                 WHERE workspace_id = $1 AND member_id = $2",
            )
            .bind(&narrowed.workspace)
            .bind(MEMBER)
            .execute(&narrowed.pool)
            .await
            .unwrap();
            assert_eq!(changed.rows_affected(), 1);
        })
        .await;
    assert_browser_refusal(&response, "google_role_not_allowed");
    assert_eq!(narrowed.token_calls(), 1);
    narrowed.assert_nothing_recorded().await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn connector_disconnected_mid_exchange_redirects_browser_and_stores_nothing() {
    // 5a: connector disconnected while exchange is paused and remains disconnected.
    let disconnected = Harness::new().await;
    let response = disconnected
        .complete_paused_at_exchange(true, || async {
            let (status, body) = disconnected
                .client
                .send(
                    "POST",
                    &format!("{INVENTORY}/disconnect"),
                    &disconnected.operator,
                    None,
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        })
        .await;
    assert_browser_refusal(&response, "google_disconnected");
    assert_eq!(disconnected.token_calls(), 1);
    disconnected.assert_nothing_recorded().await;

    // 5b: connector disconnected AND reconnected while exchange is paused (changed_at fence).
    let reconnected = Harness::new().await;
    let response = reconnected
        .complete_paused_at_exchange(true, || async {
            let (status, body) = reconnected
                .client
                .send(
                    "POST",
                    &format!("{INVENTORY}/disconnect"),
                    &reconnected.operator,
                    None,
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let (status, body) = reconnected
                .client
                .send(
                    "POST",
                    &format!("{INVENTORY}/reconnect"),
                    &reconnected.operator,
                    None,
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        })
        .await;
    assert_browser_refusal(&response, "google_disconnected");
    assert_eq!(reconnected.token_calls(), 1);
    reconnected.assert_nothing_recorded().await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn session_ended_mid_exchange_redirects_browser_and_stores_nothing() {
    let h = Harness::new().await;
    let response = h
        .complete_paused_at_exchange(true, || async {
            let deleted =
                sqlx::query("DELETE FROM sessions WHERE workspace_id = $1 AND member_id = $2")
                    .bind(&h.workspace)
                    .bind(MEMBER)
                    .execute(&h.pool)
                    .await
                    .unwrap();
            assert_eq!(deleted.rows_affected(), 1);
        })
        .await;
    assert_browser_refusal(&response, "google_session_ended");
    assert_eq!(h.token_calls(), 1);
    h.assert_nothing_recorded().await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn non_browser_complete_refusals_keep_json_status_and_error_codes() {
    // Expired consent -> 400 invalid_google_consent.
    let expired = Harness::new().await;
    let state = expired.client.start_consent(&expired.operator).await;
    expired.expire_consent().await;
    let response = expired.complete_non_browser(&state).await;
    assert_json_refusal(&response, StatusCode::BAD_REQUEST, "invalid_google_consent");
    assert_eq!(expired.token_calls(), 0);
    expired.assert_nothing_recorded().await;

    // Failed code exchange with Accept: application/json -> 502 google_exchange_failed.
    let exchange_failed = Harness::new().await;
    exchange_failed.set_fail_exchange(true);
    let state = exchange_failed
        .client
        .start_consent(&exchange_failed.operator)
        .await;
    let response = exchange_failed
        .complete_with_accepts(&state, &["application/json"])
        .await;
    assert_json_refusal(&response, StatusCode::BAD_GATEWAY, "google_exchange_failed");
    assert_eq!(exchange_failed.token_calls(), 1);
    exchange_failed.assert_nothing_recorded().await;

    // Mid-exchange role change -> 403 role_not_allowed.
    let role_changed = Harness::new().await;
    let response = role_changed
        .complete_paused_at_exchange(false, || async {
            let changed = sqlx::query(
                "UPDATE workspace_members
                 SET role = 'reviewer', presets = '{}'
                 WHERE workspace_id = $1 AND member_id = $2",
            )
            .bind(&role_changed.workspace)
            .bind(MEMBER)
            .execute(&role_changed.pool)
            .await
            .unwrap();
            assert_eq!(changed.rows_affected(), 1);
        })
        .await;
    assert_json_refusal(&response, StatusCode::FORBIDDEN, "role_not_allowed");
    assert_eq!(role_changed.token_calls(), 1);
    role_changed.assert_nothing_recorded().await;

    // Mid-exchange disconnect -> 409 connector_disconnected.
    let disconnected = Harness::new().await;
    let response = disconnected
        .complete_paused_at_exchange(false, || async {
            let (status, body) = disconnected
                .client
                .send(
                    "POST",
                    &format!("{INVENTORY}/disconnect"),
                    &disconnected.operator,
                    None,
                )
                .await;
            assert_eq!(status, StatusCode::OK, "{body}");
        })
        .await;
    assert_json_refusal(&response, StatusCode::CONFLICT, "connector_disconnected");
    assert_eq!(disconnected.token_calls(), 1);
    disconnected.assert_nothing_recorded().await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn cancelled_callback_redirects_to_screen_clears_consent_and_stores_nothing() {
    let h = Harness::new().await;
    let consent_state = h.client.start_consent(&h.operator).await;
    assert_eq!(h.pending_consent_count().await, 1);

    // Cross-site redirect from Google after clicking Cancel carries no session cookie and no code.
    let response = h
        .callback(&format!("?error=access_denied&state={consent_state}"))
        .await;
    assert_browser_refusal(&response, "google_consent_cancelled");
    assert_eq!(h.token_calls(), 0);
    assert_eq!(h.pending_consent_count().await, 0);
    h.assert_nothing_recorded().await;

    // The cancelled state can no longer be completed.
    let replay = h.complete_browser(&consent_state).await;
    assert_browser_refusal(&replay, "invalid_google_consent");
    assert_eq!(h.token_calls(), 0);
    h.assert_nothing_recorded().await;

    // Cancelling an older state or cancelling without a state does not disturb a newer consent.
    let stale = h.client.start_consent(&h.operator).await;
    let fresh = h.client.start_consent(&h.operator).await;
    let stale_cancel = h
        .callback(&format!("?error=access_denied&state={stale}"))
        .await;
    assert_browser_refusal(&stale_cancel, "google_consent_cancelled");
    assert_eq!(h.pending_consent_count().await, 1);

    let no_state_cancel = h.callback("?error=access_denied").await;
    assert_browser_refusal(&no_state_cancel, "google_consent_cancelled");
    assert_eq!(h.pending_consent_count().await, 1);

    // Valid callback for the still-active state returns the same-origin confirmation form and
    // leaves the pending consent intact for POST /complete.
    let approved = h
        .callback(&format!("?state={fresh}&code=consent-code"))
        .await;
    assert_eq!(approved.status, StatusCode::OK);
    assert_eq!(
        approved
            .headers
            .get(header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("origin"),
    );
    assert!(
        approved
            .headers
            .contains_key(header::CONTENT_SECURITY_POLICY)
    );
    assert_eq!(
        approved
            .headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store"),
    );
    let html = String::from_utf8_lossy(&approved.body);
    assert!(
        html.contains(r#"action="/api/connectors/google-workspace/complete""#),
        "{html}"
    );
    assert_eq!(h.pending_consent_count().await, 1);
    assert_eq!(h.token_calls(), 0);
    h.assert_nothing_recorded().await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn invalid_or_provider_error_callbacks_redirect_and_clear_matching_consent() {
    let h = Harness::new().await;

    // Non-cancel provider error maps to google_not_connected and clears pending consent.
    let provider_state = h.client.start_consent(&h.operator).await;
    let provider_err = h
        .callback(&format!("?error=server_error&state={provider_state}"))
        .await;
    assert_browser_refusal(&provider_err, "google_not_connected");
    assert_eq!(h.pending_consent_count().await, 0);

    // Missing code clears pending consent and redirects instead of returning a plain-text 400.
    let missing_code_state = h.client.start_consent(&h.operator).await;
    let missing_code = h.callback(&format!("?state={missing_code_state}")).await;
    assert_browser_refusal(&missing_code, "invalid_google_consent");
    assert_eq!(h.pending_consent_count().await, 0);

    // Invalid code, empty query, malformed state, and empty error all redirect cleanly.
    let bad_code_state = h.client.start_consent(&h.operator).await;
    let bad_code = h
        .callback(&format!("?state={bad_code_state}&code=bad%3Cscript%3E"))
        .await;
    assert_browser_refusal(&bad_code, "invalid_google_consent");
    assert_eq!(h.pending_consent_count().await, 0);

    for query in [
        "",
        "?state=not-a-state&code=consent-code",
        "?error=&state=not-a-state&code=consent-code",
    ] {
        let response = h.callback(query).await;
        assert_browser_refusal(&response, "invalid_google_consent");
    }

    // Malformed query strings that trigger QueryRejection (duplicate parameters) and invalid
    // UTF-8 percent-encoding (which form_urlencoded decodes lossily to U+FFFD rather than
    // rejecting) all redirect to the screen without disturbing an active pending consent.
    let active_state = h.client.start_consent(&h.operator).await;
    assert_eq!(h.pending_consent_count().await, 1);
    for (query, expected_reason) in [
        ("?state=a&state=b", "invalid_google_consent"),
        ("?code=a&code=b", "invalid_google_consent"),
        (
            "?error=access_denied&error=server_error",
            "invalid_google_consent",
        ),
        ("?state=%FF&code=consent-code", "invalid_google_consent"),
        ("?error=%FF", "google_not_connected"),
    ] {
        let response = h.callback(query).await;
        assert_browser_refusal(&response, expected_reason);
        assert_eq!(h.pending_consent_count().await, 1);
    }
    let approved = h
        .callback(&format!("?state={active_state}&code=consent-code"))
        .await;
    assert_eq!(approved.status, StatusCode::OK);
    assert_eq!(h.pending_consent_count().await, 1);

    // A server without Google Workspace configured answers 404 like Slack's callback.
    let unconfigured = crate::app(
        AppState {
            pool: h.pool.clone(),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            github: None,
            oidc: None,
            evidence_store: None,
        },
        Path::new("unused"),
    );
    let missing = send_callback(unconfigured, "?error=access_denied").await;
    assert_json_refusal(&missing, StatusCode::NOT_FOUND, "not_found");

    assert_eq!(h.token_calls(), 0);
    h.assert_nothing_recorded().await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn callback_pending_consent_cleanup_is_isolated_across_workspaces() {
    let a = Harness::new().await;
    let b = Harness::new().await;
    let state_a = a.client.start_consent(&a.operator).await;
    let state_b = b.client.start_consent(&b.operator).await;
    assert_eq!(a.pending_consent_count().await, 1);
    assert_eq!(b.pending_consent_count().await, 1);

    // Sending workspace B's pending state to workspace A's public callback must never clear
    // workspace B's (or workspace A's unrelated) pending consent.
    for (query, expected_reason) in [
        (
            format!("?error=access_denied&state={state_b}"),
            "google_consent_cancelled",
        ),
        (format!("?state={state_b}"), "invalid_google_consent"),
        (
            format!("?error=server_error&state={state_b}"),
            "google_not_connected",
        ),
    ] {
        let response = a.callback(&query).await;
        assert_browser_refusal(&response, expected_reason);
        assert_eq!(
            b.pending_consent_count().await,
            1,
            "workspace A callback ({query}) must never clear workspace B's pending consent",
        );
        assert_eq!(a.pending_consent_count().await, 1);
    }

    // Forged 64-hex states leave both workspaces' pending consents intact.
    let forged = access::random_token().unwrap();
    for (query, expected_reason) in [
        (
            format!("?error=access_denied&state={forged}"),
            "google_consent_cancelled",
        ),
        (format!("?state={forged}"), "invalid_google_consent"),
    ] {
        let response = a.callback(&query).await;
        assert_browser_refusal(&response, expected_reason);
        assert_eq!(a.pending_consent_count().await, 1);
        assert_eq!(b.pending_consent_count().await, 1);
    }

    // Cancelling workspace A's own state clears only workspace A; workspace B can still complete.
    let own_cancel = a
        .callback(&format!("?error=access_denied&state={state_a}"))
        .await;
    assert_browser_refusal(&own_cancel, "google_consent_cancelled");
    assert_eq!(a.pending_consent_count().await, 0);
    assert_eq!(b.pending_consent_count().await, 1);

    let b_completed = b.complete_browser(&state_b).await;
    assert_eq!(b_completed.status, StatusCode::SEE_OTHER);
    assert_eq!(
        b_completed
            .headers
            .get(header::LOCATION)
            .and_then(|value| value.to_str().ok()),
        Some("/google-workspace"),
    );
    assert_eq!(b.pending_consent_count().await, 0);
    assert_eq!(b.token_calls(), 1);
    assert_eq!(a.token_calls(), 0);
    a.assert_nothing_recorded().await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GOOGLE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn complete_respects_accept_media_ranges_and_quality_weights() {
    let h = Harness::new().await;
    let unknown = "a".repeat(64);

    // Non-browser Accept headers keep JSON responses, including q=0, lower HTML weight (whether
    // application/json matches explicitly, via application/*, or via */*), and substring
    // non-matches like text/html-sandboxed.
    for accepts in [
        &["application/json"][..],
        &["*/*"],
        &["application/json, text/html;q=0"],
        &["application/json, text/html;q=0.1"],
        &["application/json", "text/html;q=0"],
        &["*/*, text/html;q=0.1"],
        &["application/*, text/html;q=0.5"],
        &["text/html;q=0.5, */*;q=0.8"],
        &["text/html;q=0, */*"],
        &["application/*;q=0, application/json;q=0.8, text/html;q=0.5"],
        &["text/html-sandboxed"],
    ] {
        let response = h.complete_with_accepts(&unknown, accepts).await;
        assert_json_refusal(&response, StatusCode::BAD_REQUEST, "invalid_google_consent");
    }

    // Browser Accept headers with mixed case, multiple headers, or explicit q=0 overriding
    // wildcards for application/json redirect to the screen.
    for accepts in [
        &["text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"][..],
        &["Text/HTML"],
        &["application/xml", "text/html;q=0.9"],
        &["application/json;q=0.5", "text/html;q=0.8"],
        &["*/*, application/json;q=0, text/html;q=0.1"],
        &["application/*, application/json;q=0, text/html;q=0.5"],
        &["*/*, application/*;q=0, text/html;q=0.1"],
    ] {
        let response = h.complete_with_accepts(&unknown, accepts).await;
        assert_browser_refusal(&response, "invalid_google_consent");
    }
    assert_eq!(h.token_calls(), 0);
    h.assert_nothing_recorded().await;
}
