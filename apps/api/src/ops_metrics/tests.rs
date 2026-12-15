use std::{
    collections::HashMap,
    fs,
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    num::NonZeroU64,
    os::unix::fs::PermissionsExt,
    panic::AssertUnwindSafe,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::{
    Extension, Json, Router,
    body::{Body, to_bytes},
    extract::State as Fixture,
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use chrono::{DateTime, TimeDelta, Utc};
use futures_util::FutureExt;
use open_compliance_core::scratch_database::ScratchDatabase;
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tokio::net::TcpListener;
use tower::ServiceExt;
use url::Url;

use super::*;
use crate::{
    AppState,
    access::{self, AccessPolicy, OidcSessionPolicy, Role},
    collection_catch_up::CatchUpSettings,
    evidence_store::EvidenceStore,
    github_routes::Connection,
    github_schedule,
    github_schedule_store::{self as schedules, Scope},
    github_transport::{AppCredentials, GitHubTransport, fake_listing},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const INSTALLATION_ID: u64 = 2;
const REPOSITORY_ID: u64 = 987;

fn lazy_pool() -> PgPool {
    PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(250))
        .connect_lazy("postgres://unused@127.0.0.1:9/unused")
        .unwrap()
}

fn lazy_state(public_demo: bool) -> AppState {
    AppState {
        pool: lazy_pool(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, public_demo).unwrap(),
        oidc: None,
        github: None,
    }
}

fn env_lookup(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> + 'static {
    let owned: Vec<(String, String)> = pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |key| {
        owned
            .iter()
            .find(|(candidate, _)| candidate == key)
            .map(|(_, value)| value.clone())
            .filter(|value| !value.is_empty())
    }
}

fn write_token_file(contents: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("metrics-token");
    fs::write(&path, contents).unwrap();
    (dir, path.to_string_lossy().into_owned())
}

fn parse_metrics(body: &str) -> HashMap<String, f64> {
    let mut parsed = HashMap::new();
    for line in body.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (series, raw_value) = line
            .rsplit_once(' ')
            .unwrap_or_else(|| panic!("invalid Prometheus metric line: {line:?}"));
        let value: f64 = raw_value
            .parse()
            .unwrap_or_else(|_| panic!("non-numeric Prometheus value on line: {line:?}"));
        assert!(
            parsed.insert(series.to_owned(), value).is_none(),
            "duplicate Prometheus series {series}"
        );
    }
    parsed
}

fn metric(metrics: &HashMap<String, f64>, series: &str) -> f64 {
    *metrics
        .get(series)
        .unwrap_or_else(|| panic!("missing Prometheus series {series}"))
}

struct ScratchDb {
    pool: PgPool,
}

async fn with_scratch_db<F, Fut>(body: F)
where
    F: FnOnce(ScratchDb) -> Fut,
    Fut: Future<Output = ()>,
{
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    ScratchDatabase::run_with_options(
        ScratchDatabase::migrated(&url, &open_compliance_migrations::MIGRATOR),
        "oc_ops_metrics",
        1,
        |base_pool, options| async move {
            base_pool.close().await;
            let pool = PgPoolOptions::new()
                .max_connections(4)
                .connect_with(options.options([("timezone", "UTC")]))
                .await
                .unwrap();
            let result = AssertUnwindSafe(body(ScratchDb { pool: pool.clone() }))
                .catch_unwind()
                .await;
            pool.close().await;
            if let Err(payload) = result {
                std::panic::resume_unwind(payload);
            }
        },
    )
    .await;
}

async fn sign_in(pool: &PgPool, app: &Router, workspace: &str, member: &str, role: Role) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn default_config_leaves_metrics_disabled_and_public_endpoint_returns_404() {
    let unset = env_lookup(&[]);
    let settings = configure_from(&unset, false).unwrap();
    assert!(settings.bind.is_none());
    assert!(settings.token.is_none());
    assert!(!settings.public_enabled);
    assert!(settings.public_metrics().is_none());

    let dist = tempfile::tempdir().unwrap();
    fs::write(dist.path().join("index.html"), "<html>app</html>").unwrap();
    let app = crate::app(lazy_state(false), dist.path());

    // /api/metrics is unreachable (404 not_found) by default on the public listener.
    let api_response = app
        .clone()
        .oneshot(Request::get("/api/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(api_response.status(), StatusCode::NOT_FOUND);
    assert_eq!(api_response.headers()[header::CACHE_CONTROL], "no-store");
    let body = to_bytes(api_response.into_body(), 4096).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap(),
        json!({ "error": "not_found" })
    );

    // /metrics on the public listener never serves Prometheus metrics (only SPA fallback).
    let root_response = app
        .oneshot(Request::get("/metrics").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let root_body = to_bytes(root_response.into_body(), 4096).await.unwrap();
    let root_text = String::from_utf8_lossy(&root_body);
    assert!(!root_text.contains("open_compliance_"));
}

#[tokio::test]
async fn config_rejects_unsafe_combinations_and_accepts_valid_loopback_and_token_configs() {
    let (_dir, token_path) = write_token_file("metrics-fixture-secret-token-9f8e7d6c\n");
    let (_empty_dir, empty_path) = write_token_file("\n");
    let (_ws_dir, ws_path) = write_token_file("has space\n");

    // Loopback bind without token is allowed.
    let loopback = env_lookup(&[(BIND_SETTING, "127.0.0.1:9090")]);
    let settings = configure_from(&loopback, false).unwrap();
    assert_eq!(
        settings.bind,
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9090))
    );
    assert!(settings.token.is_none());
    assert!(!settings.public_enabled);

    // Loopback IPv6 bind with token file is allowed.
    let loopback_v6 = env_lookup(&[
        (BIND_SETTING, "[::1]:9090"),
        (TOKEN_FILE_SETTING, &token_path),
    ]);
    let settings = configure_from(&loopback_v6, false).unwrap();
    assert!(settings.bind.unwrap().ip().is_loopback());
    let token = settings.token.unwrap();
    assert!(
        !format!("{token:?}").contains("metrics-fixture-secret-token"),
        "Debug formatting must never print the metrics token"
    );

    // Non-loopback bind without token file MUST be refused (config and bind helper).
    let open_no_token = env_lookup(&[(BIND_SETTING, "0.0.0.0:9090")]);
    assert!(configure_from(&open_no_token, false).is_err());
    assert!(
        MetricsListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0), None)
            .await
            .is_err()
    );

    // Non-loopback bind with token file is accepted.
    let open_with_token = env_lookup(&[
        (BIND_SETTING, "0.0.0.0:9090"),
        (TOKEN_FILE_SETTING, &token_path),
    ]);
    assert!(configure_from(&open_with_token, false).is_ok());

    // Public metrics without token file is refused.
    let public_no_token = env_lookup(&[(PUBLIC_SETTING, "true")]);
    assert!(configure_from(&public_no_token, false).is_err());

    // Public metrics in public demo mode is refused even with a token file.
    let public_with_token =
        env_lookup(&[(PUBLIC_SETTING, "true"), (TOKEN_FILE_SETTING, &token_path)]);
    assert!(configure_from(&public_with_token, true).is_err());
    let public_ok = configure_from(&public_with_token, false).unwrap();
    assert!(public_ok.public_metrics().is_some());

    // Token file alone (neither listener enabled) is rejected so misconfiguration is not silent.
    let orphan_token = env_lookup(&[(TOKEN_FILE_SETTING, &token_path)]);
    assert!(configure_from(&orphan_token, false).is_err());

    // Invalid bind, invalid public flag, missing/empty/whitespace token files are rejected.
    for invalid_env in [
        vec![(BIND_SETTING, "not-an-address")],
        vec![(PUBLIC_SETTING, "yes")],
        vec![
            (BIND_SETTING, "127.0.0.1:9090"),
            (TOKEN_FILE_SETTING, "/nonexistent/metrics-token-file"),
        ],
        vec![
            (BIND_SETTING, "127.0.0.1:9090"),
            (TOKEN_FILE_SETTING, empty_path.as_str()),
        ],
        vec![
            (BIND_SETTING, "127.0.0.1:9090"),
            (TOKEN_FILE_SETTING, ws_path.as_str()),
        ],
    ] {
        let lookup = env_lookup(&invalid_env);
        assert!(
            configure_from(&lookup, false).is_err(),
            "expected config error for {invalid_env:?}"
        );
    }
}

#[test]
fn token_auth_rejects_missing_wrong_and_malformed_bearer_headers_and_accepts_valid_token() {
    let secret = "ops-metrics-bearer-secret-42";
    let token = MetricsToken::from_secret(secret).unwrap();

    assert_eq!(
        token.verify_headers(&HeaderMap::new()),
        Err(AuthFailure::Required)
    );

    let with_auth = |value: &str| {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, HeaderValue::from_str(value).unwrap());
        headers
    };

    for rejected in [
        secret.to_owned(),
        format!("Basic {secret}"),
        "Bearer ".to_owned(),
        format!("Bearer {secret}-extra"),
        format!("Bearer {}", &secret[..secret.len() - 1]),
        format!("Bearer {secret} trailing"),
    ] {
        assert_eq!(
            token.verify_headers(&with_auth(&rejected)),
            Err(AuthFailure::Invalid),
            "accepted invalid authorization header {rejected:?}"
        );
    }

    // Duplicate Authorization headers are rejected.
    let mut duplicate = with_auth(&format!("Bearer {secret}"));
    duplicate.append(
        header::AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {secret}")).unwrap(),
    );
    assert_eq!(token.verify_headers(&duplicate), Err(AuthFailure::Invalid));

    // Exact match with case-insensitive Bearer scheme succeeds.
    assert!(
        token
            .verify_headers(&with_auth(&format!("Bearer {secret}")))
            .is_ok()
    );
    assert!(
        token
            .verify_headers(&with_auth(&format!("bearer {secret}")))
            .is_ok()
    );
}

#[tokio::test]
async fn dedicated_listener_enforces_path_method_and_bearer_token() {
    let secret = "dedicated-listener-token-abc123";
    let token = Arc::new(MetricsToken::from_secret(secret).unwrap());
    let listener = MetricsListener::bind(
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
        Some(token),
    )
    .await
    .unwrap();
    let address = listener.local_addr().unwrap();
    let server = listener.spawn(lazy_state(false));
    let client = reqwest::Client::new();
    let base = format!("http://{address}");

    let not_found = client.get(format!("{base}/other")).send().await.unwrap();
    assert_eq!(not_found.status(), StatusCode::NOT_FOUND);

    let bad_method = client.post(format!("{base}/metrics")).send().await.unwrap();
    assert_eq!(bad_method.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(bad_method.headers()[header::ALLOW], "GET");

    let missing = client.get(format!("{base}/metrics")).send().await.unwrap();
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(missing.headers()[header::WWW_AUTHENTICATE], "Bearer");

    let wrong = client
        .get(format!("{base}/metrics"))
        .header(header::AUTHORIZATION, "Bearer wrong-token")
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(wrong.headers()[header::WWW_AUTHENTICATE], "Bearer");

    // Authorized request hits the collector; lazy unreachable DB returns 503 rather than bogus 0s.
    let db_down = client
        .get(format!("{base}/metrics"))
        .header(header::AUTHORIZATION, format!("Bearer {secret}"))
        .send()
        .await
        .unwrap();
    assert_eq!(db_down.status(), StatusCode::SERVICE_UNAVAILABLE);

    server.shutdown().await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_session_is_refused_on_metrics_and_operational_endpoints() {
    with_scratch_db(|scratch| async move {
        let workspace = access::random_token().unwrap();
        let state = AppState {
            pool: scratch.pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        };

        let default_app = crate::app(state.clone(), Path::new("unused"));
        let operator_cookie = sign_in(
            &scratch.pool,
            &default_app,
            &workspace,
            "ops-admin",
            Role::Operator,
        )
        .await;
        let reviewer_cookie = sign_in(
            &scratch.pool,
            &default_app,
            &workspace,
            "external-reviewer",
            Role::Reviewer,
        )
        .await;

        // 1. Default public listener refuses /api/metrics with 404 for unauthenticated, reviewer, and operator.
        for cookie in [
            None,
            Some(reviewer_cookie.as_str()),
            Some(operator_cookie.as_str()),
        ] {
            let mut request = Request::get("/api/metrics");
            if let Some(cookie) = cookie {
                request = request.header(header::COOKIE, cookie);
            }
            let response = default_app
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }

        // 2. Reviewer session is refused on every operational endpoint on the public listener.
        for path in [
            "/api/workspace/setup-check",
            "/api/workspace/setup-checklist",
            "/api/connectors/inventory",
            "/api/connector-coverage",
            "/api/notifications",
            "/api/connectors/github/schedule",
        ] {
            let response = default_app
                .clone()
                .oneshot(
                    Request::get(path)
                        .header(header::COOKIE, &reviewer_cookie)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::FORBIDDEN,
                "reviewer was not refused with 403 on {path}"
            );
            let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap()["error"],
                "role_not_allowed",
                "unexpected refusal body on {path}"
            );
        }

        // Reviewer session also cannot read token-scoped /api/v1/status.
        let status_response = default_app
            .clone()
            .oneshot(
                Request::get("/api/v1/status")
                    .header(header::COOKIE, &reviewer_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(status_response.status(), StatusCode::UNAUTHORIZED);

        // 3. Opt-in public /api/metrics requires the configured Bearer token and refuses sessions.
        let metrics_secret = "public-metrics-token-secret-xyz987";
        let token = Arc::new(MetricsToken::from_secret(metrics_secret).unwrap());
        let public_metrics_app = default_app.layer(Extension(PublicMetrics::new(token)));

        for (cookie, auth, expected_code) in [
            (None, None, "metrics_token_required"),
            (
                Some(reviewer_cookie.as_str()),
                None,
                "metrics_token_required",
            ),
            (
                Some(operator_cookie.as_str()),
                None,
                "metrics_token_required",
            ),
            (
                Some(reviewer_cookie.as_str()),
                Some("Bearer wrong-token"),
                "metrics_token_invalid",
            ),
        ] {
            let mut request = Request::get("/api/metrics");
            if let Some(cookie) = cookie {
                request = request.header(header::COOKIE, cookie);
            }
            if let Some(auth) = auth {
                request = request.header(header::AUTHORIZATION, auth);
            }
            let response = public_metrics_app
                .clone()
                .oneshot(request.body(Body::empty()).unwrap())
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(response.headers()[header::WWW_AUTHENTICATE], "Bearer");
            let body = to_bytes(response.into_body(), 16 * 1024).await.unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap()["error"],
                expected_code
            );
        }

        // Valid Bearer token succeeds and never leaks the token or workspace ID.
        let ok = public_metrics_app
            .oneshot(
                Request::get("/api/metrics")
                    .header(header::AUTHORIZATION, format!("Bearer {metrics_secret}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK);
        assert_eq!(ok.headers()[header::CONTENT_TYPE], CONTENT_TYPE);
        assert_eq!(ok.headers()[header::CACHE_CONTROL], "no-store");
        let text = String::from_utf8(to_bytes(ok.into_body(), 256 * 1024).await.unwrap().to_vec())
            .unwrap();
        assert!(text.contains("open_compliance_db_pool_connections"));
        assert!(!text.contains(metrics_secret));
        assert!(!text.contains(&workspace));
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn dedicated_loopback_listener_serves_live_db_pool_evidence_store_notifications_and_due_work()
{
    with_scratch_db(|scratch| async move {
        let evidence_dir = tempfile::tempdir().unwrap();
        fs::set_permissions(evidence_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let store = EvidenceStore::open(evidence_dir.path().to_owned()).unwrap();

        let state = AppState {
            pool: scratch.pool.clone(),
            evidence_store: Some(store.clone()),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        };

        let open_listener =
            MetricsListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), None)
                .await
                .unwrap();
        let open_addr = open_listener.local_addr().unwrap();
        let open_server = open_listener.spawn(state.clone());

        let token_secret = "loopback-protected-metrics-secret-55aa";
        let token_listener = MetricsListener::bind(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            Some(Arc::new(MetricsToken::from_secret(token_secret).unwrap())),
        )
        .await
        .unwrap();
        let token_addr = token_listener.local_addr().unwrap();
        let token_server = token_listener.spawn(state.clone());

        let client = reqwest::Client::new();
        let scrape_open = || async {
            let response = client
                .get(format!("http://{open_addr}/metrics"))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(response.headers()[header::CONTENT_TYPE], CONTENT_TYPE);
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            response.text().await.unwrap()
        };

        // Baseline empty schema.
        let baseline_text = scrape_open().await;
        let baseline = parse_metrics(&baseline_text);
        assert_eq!(
            metric(&baseline, "open_compliance_evidence_store_configured"),
            1.0
        );
        assert_eq!(
            metric(&baseline, "open_compliance_evidence_store_bytes"),
            0.0
        );
        assert_eq!(
            metric(&baseline, "open_compliance_evidence_store_objects"),
            0.0
        );
        assert_eq!(
            metric(&baseline, "open_compliance_db_pool_max_connections"),
            4.0
        );
        assert_eq!(
            metric(
                &baseline,
                "open_compliance_notification_failures_total{channel=\"email\"}"
            ),
            0.0
        );
        assert_eq!(
            metric(
                &baseline,
                "open_compliance_notification_failures_total{channel=\"webhook\"}"
            ),
            0.0
        );
        assert_eq!(
            metric(
                &baseline,
                "open_compliance_notification_failures_total{channel=\"slack\"}"
            ),
            0.0
        );
        assert_eq!(
            metric(
                &baseline,
                "open_compliance_notification_failures_total{channel=\"teams\"}"
            ),
            0.0
        );
        assert_eq!(
            metric(
                &baseline,
                "open_compliance_due_work_queue{kind=\"connector_schedules\"}"
            ),
            0.0
        );
        assert_eq!(
            metric(
                &baseline,
                "open_compliance_due_work_queue{kind=\"notification_deliveries\"}"
            ),
            0.0
        );
        assert_eq!(
            metric(
                &baseline,
                "open_compliance_due_work_queue{kind=\"collection_alerts\"}"
            ),
            0.0
        );
        assert_eq!(
            metric(
                &baseline,
                "open_compliance_scheduler_lag_seconds{connector=\"knowbe4\"}"
            ),
            0.0
        );
        assert_eq!(
            metric(
                &baseline,
                "open_compliance_connector_last_complete_collection_timestamp_seconds{connector=\"knowbe4\"}"
            ),
            0.0
        );
        assert_eq!(
            metric(
                &baseline,
                "open_compliance_connector_failed_runs_total{connector=\"knowbe4\"}"
            ),
            0.0
        );
        assert_eq!(
            metric(
                &baseline,
                "open_compliance_scheduler_lag_seconds{connector=\"onepassword\"}"
            ),
            0.0
        );
        assert_eq!(
            metric(
                &baseline,
                "open_compliance_connector_last_complete_collection_timestamp_seconds{connector=\"onepassword\"}"
            ),
            0.0
        );
        assert_eq!(
            metric(
                &baseline,
                "open_compliance_connector_failed_runs_total{connector=\"onepassword\"}"
            ),
            0.0
        );

        // 1. Evidence store writes move byte and object gauges; body text never appears in metrics.
        let secret_body = b"CONFIDENTIAL-EVIDENCE-BODY-SHOULD-NEVER-APPEAR-IN-METRICS".repeat(2);
        let second_body = vec![b'x'; 305];
        let expected_bytes = (secret_body.len() + second_body.len()) as f64;
        store.write(secret_body).await.unwrap();
        store.write(second_body).await.unwrap();

        // 2. Notification failures, due deliveries, undelivered alerts, and due/disconnected schedules.
        let workspace = access::random_token().unwrap();
        sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
            .bind(&workspace)
            .execute(&scratch.pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO notification_deliveries
                 (workspace_id, event, channel, recipient_member_id, dedupe_key, message, status, failure, next_attempt_at, finished_at)
             VALUES
                 ($1, 'work_digest', 'email', 'alice', 'fail-email-1', '{}'::jsonb, 'failed', 'timeout', statement_timestamp(), statement_timestamp()),
                 ($1, 'work_digest', 'email', 'bob', 'fail-email-2', '{}'::jsonb, 'failed', 'unreachable', statement_timestamp(), statement_timestamp()),
                 ($1, 'collection_incomplete', 'webhook', NULL, 'fail-hook-1', '{}'::jsonb, 'failed', 'rejected', statement_timestamp(), statement_timestamp()),
                 ($1, 'collection_incomplete', 'slack', NULL, 'fail-slack-1', '{}'::jsonb, 'failed', 'timeout', statement_timestamp(), statement_timestamp()),
                 ($1, 'connector_attention', 'slack', NULL, 'fail-slack-2', '{}'::jsonb, 'failed', 'blocked_destination', statement_timestamp(), statement_timestamp()),
                 ($1, 'check_failed', 'teams', NULL, 'fail-teams-1', '{}'::jsonb, 'failed', 'rejected', statement_timestamp(), statement_timestamp()),
                 ($1, 'work_digest', 'email', 'carol', 'suppressed-1', '{}'::jsonb, 'suppressed', 'no_contact_address', statement_timestamp(), statement_timestamp()),
                 ($1, 'connector_attention', 'slack', NULL, 'suppressed-slack-1', '{}'::jsonb, 'suppressed', 'opted_out', statement_timestamp(), statement_timestamp()),
                 ($1, 'work_digest', 'email', 'dave', 'due-1', '{}'::jsonb, 'pending', NULL, statement_timestamp() - interval '2 minutes', NULL),
                 ($1, 'work_digest', 'email', 'erin', 'due-2', '{}'::jsonb, 'pending', NULL, statement_timestamp() - interval '1 minute', NULL),
                 ($1, 'collection_incomplete', 'webhook', NULL, 'due-3', '{}'::jsonb, 'pending', NULL, statement_timestamp() - interval '30 seconds', NULL),
                 ($1, 'work_digest', 'email', 'frank', 'future-1', '{}'::jsonb, 'pending', NULL, statement_timestamp() + interval '1 hour', NULL)",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO collection_alerts (workspace_id, source, kind, run_id, incomplete_runs, reason, delivered_at)
             VALUES ($1, 'github', 'consecutive_incomplete_runs', 1, 1, 'source_unavailable', NULL),
                    ($1, 'github', 'consecutive_incomplete_runs', 2, 1, 'source_unavailable', statement_timestamp())",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();
        // Overdue enabled AWS schedule (connected).
        sqlx::query(
            "INSERT INTO aws_check_schedules (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
             VALUES ($1, 1, true, statement_timestamp() - interval '10 minutes', 'ops')",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();
        // Overdue Okta schedule, but disconnected in connector_inventory — must NOT count as due or lagging.
        sqlx::query(
            "INSERT INTO okta_check_schedules (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
             VALUES ($1, 1, true, statement_timestamp() - interval '20 minutes', 'ops')",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO connector_inventory (workspace_id, provider, resources, disconnected_by_member_id, disconnected_at, updated_by_member_id)
             VALUES ($1, 'okta', ARRAY['org.example.invalid'], 'ops', statement_timestamp(), 'ops')",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();
        // Overdue enabled KnowBe4 schedule (connected) with a complete run followed by a failed run.
        sqlx::query(
            "INSERT INTO knowbe4_check_schedules (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
             VALUES ($1, 1, true, statement_timestamp() - interval '15 minutes', 'ops')",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();
        let knowbe4_complete_epoch: f64 = sqlx::query_scalar(
            "INSERT INTO knowbe4_runs
                 (workspace_id, base_url, trigger, requested_by_member_id, started_at, finished_at, outcome, complete, failure, check_id, receipt)
             VALUES
                 ($1, 'https://us.api.knowbe4.com', 'scheduled', NULL, statement_timestamp() - interval '2 hours 5 minutes', statement_timestamp() - interval '2 hours', 'passed', true, NULL, 'knowbe4-ops-metrics-complete', '{}'::jsonb)
             RETURNING EXTRACT(EPOCH FROM finished_at)::double precision",
        )
        .bind(&workspace)
        .fetch_one(&scratch.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO knowbe4_runs
                 (workspace_id, base_url, trigger, requested_by_member_id, started_at, finished_at, outcome, complete, failure, check_id, receipt)
             VALUES
                 ($1, 'https://us.api.knowbe4.com', 'scheduled', NULL, statement_timestamp() - interval '25 minutes', statement_timestamp() - interval '24 minutes', 'insufficient_evidence', false, NULL, 'knowbe4-ops-metrics-failed', '{}'::jsonb)",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();
        // Overdue enabled 1Password schedule with one complete run and one failed run.
        sqlx::query(
            "INSERT INTO onepassword_check_schedules (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
             VALUES ($1, 1, true, statement_timestamp() - interval '15 minutes', 'ops')",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO onepassword_runs
                 (workspace_id, account_id, base_url, trigger, requested_by_member_id, started_at, finished_at, outcome, complete, failure, check_id, receipt)
             VALUES
                 ($1, 'acct-1password', 'https://events.1password.com', 'scheduled', NULL, statement_timestamp() - interval '31 minutes', statement_timestamp() - interval '30 minutes', 'passed', true, NULL, 'onepassword-check-1', '{}'::jsonb),
                 ($1, 'acct-1password', 'https://events.1password.com', 'scheduled', NULL, statement_timestamp() - interval '5 minutes', statement_timestamp() - interval '4 minutes', 'insufficient_evidence', false, 'rate_limited', 'onepassword-check-2', '{}'::jsonb)",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();

        // 3. Hold one pool connection open during scrape so db_pool active >= 1 is observed.
        let held_connection = scratch.pool.acquire().await.unwrap();
        let updated_text = scrape_open().await;
        drop(held_connection);

        let updated = parse_metrics(&updated_text);
        assert_eq!(
            metric(&updated, "open_compliance_evidence_store_bytes"),
            expected_bytes
        );
        assert_eq!(
            metric(&updated, "open_compliance_evidence_store_objects"),
            2.0
        );
        assert!(
            metric(
                &updated,
                "open_compliance_db_pool_connections{state=\"active\"}"
            ) >= 1.0,
            "expected active DB pool connection >= 1 while holding a connection"
        );
        assert!(
            metric(
                &updated,
                "open_compliance_db_pool_connections{state=\"total\"}"
            ) >= 1.0
        );
        assert_eq!(
            metric(
                &updated,
                "open_compliance_notification_failures_total{channel=\"email\"}"
            ),
            2.0
        );
        assert_eq!(
            metric(
                &updated,
                "open_compliance_notification_failures_total{channel=\"webhook\"}"
            ),
            1.0
        );
        assert_eq!(
            metric(
                &updated,
                "open_compliance_notification_failures_total{channel=\"slack\"}"
            ),
            2.0
        );
        assert_eq!(
            metric(
                &updated,
                "open_compliance_notification_failures_total{channel=\"teams\"}"
            ),
            1.0
        );
        assert_eq!(
            metric(
                &updated,
                "open_compliance_due_work_queue{kind=\"notification_deliveries\"}"
            ),
            3.0
        );
        assert_eq!(
            metric(
                &updated,
                "open_compliance_due_work_queue{kind=\"collection_alerts\"}"
            ),
            1.0
        );
        assert_eq!(
            metric(
                &updated,
                "open_compliance_due_work_queue{kind=\"connector_schedules\"}"
            ),
            3.0
        );
        assert!(
            metric(
                &updated,
                "open_compliance_scheduler_lag_seconds{connector=\"aws\"}"
            ) >= 500.0
        );
        assert_eq!(
            metric(
                &updated,
                "open_compliance_scheduler_lag_seconds{connector=\"okta\"}"
            ),
            0.0
        );
        assert!(
            metric(
                &updated,
                "open_compliance_scheduler_lag_seconds{connector=\"knowbe4\"}"
            ) >= 1400.0
        );
        let knowbe4_last_complete = metric(
            &updated,
            "open_compliance_connector_last_complete_collection_timestamp_seconds{connector=\"knowbe4\"}",
        );
        assert!(knowbe4_last_complete > 0.0);
        assert!((knowbe4_last_complete - knowbe4_complete_epoch).abs() < 1.0);
        assert_eq!(
            metric(
                &updated,
                "open_compliance_connector_failed_runs_total{connector=\"knowbe4\"}"
            ),
            1.0
        );
        assert!(
            metric(
                &updated,
                "open_compliance_scheduler_lag_seconds{connector=\"onepassword\"}"
            ) >= 800.0
        );
        assert!(
            metric(
                &updated,
                "open_compliance_connector_last_complete_collection_timestamp_seconds{connector=\"onepassword\"}"
            ) > 0.0
        );
        assert_eq!(
            metric(
                &updated,
                "open_compliance_connector_failed_runs_total{connector=\"onepassword\"}"
            ),
            1.0
        );
        assert!(!updated_text.contains(&workspace));
        assert!(!updated_text.contains("CONFIDENTIAL-EVIDENCE-BODY"));

        // 4. Token-protected listener rejects unauthenticated/wrong token and serves with valid token.
        let refused = client
            .get(format!("http://{token_addr}/metrics"))
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);

        let authorized = client
            .get(format!("http://{token_addr}/metrics"))
            .header(header::AUTHORIZATION, format!("Bearer {token_secret}"))
            .send()
            .await
            .unwrap();
        assert_eq!(authorized.status(), StatusCode::OK);
        let token_text = authorized.text().await.unwrap();
        assert!(!token_text.contains(token_secret));
        let token_metrics = parse_metrics(&token_text);
        assert_eq!(
            metric(&token_metrics, "open_compliance_evidence_store_bytes"),
            expected_bytes
        );

        // 5. Disconnecting KnowBe4 clears lag and due schedules while keeping run history.
        sqlx::query(
            "INSERT INTO connector_inventory (workspace_id, provider, resources, disconnected_by_member_id, disconnected_at, updated_by_member_id)
             VALUES ($1, 'knowbe4', ARRAY['https://us.api.knowbe4.com'], 'ops', statement_timestamp(), 'ops')",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();

        let disconnected_text = scrape_open().await;
        let disconnected = parse_metrics(&disconnected_text);
        assert_eq!(
            metric(
                &disconnected,
                "open_compliance_scheduler_lag_seconds{connector=\"knowbe4\"}"
            ),
            0.0
        );
        assert_eq!(
            metric(
                &disconnected,
                "open_compliance_due_work_queue{kind=\"connector_schedules\"}"
            ),
            2.0
        );
        let disconnected_last_complete = metric(
            &disconnected,
            "open_compliance_connector_last_complete_collection_timestamp_seconds{connector=\"knowbe4\"}",
        );
        assert!(disconnected_last_complete > 0.0);
        assert!((disconnected_last_complete - knowbe4_complete_epoch).abs() < 1.0);
        assert_eq!(
            metric(
                &disconnected,
                "open_compliance_connector_failed_runs_total{connector=\"knowbe4\"}"
            ),
            1.0
        );

        open_server.shutdown().await;
        token_server.shutdown().await;
    })
    .await;
}

#[derive(Clone)]
struct SyntheticGitHub {
    paused: Arc<AtomicBool>,
}

impl SyntheticGitHub {
    fn router(self) -> Router {
        Router::new()
            .route(
                "/app/installations/{installation}/access_tokens",
                post(|| async {
                    (
                        StatusCode::CREATED,
                        Json(json!({ "token": "synthetic-installation-token" })),
                    )
                }),
            )
            .route(
                "/installation/repositories",
                get(|Fixture(source): Fixture<SyntheticGitHub>| async move {
                    if source.paused.load(Ordering::Relaxed) {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                    Json(json!({
                        "total_count": 1,
                        "repositories": [{ "id": REPOSITORY_ID, "full_name": "example/app" }]
                    }))
                    .into_response()
                }),
            )
            .route(
                "/graphql",
                post(|Fixture(source): Fixture<SyntheticGitHub>| async move {
                    if source.paused.load(Ordering::Relaxed) {
                        return StatusCode::SERVICE_UNAVAILABLE.into_response();
                    }
                    Json(fake_listing::page(1, Vec::new(), false)).into_response()
                }),
            )
            .with_state(self)
    }
}

fn now_whole_seconds() -> DateTime<Utc> {
    DateTime::from_timestamp(Utc::now().timestamp(), 0).unwrap()
}

#[tokio::test]
#[ignore = "requires openssl and OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn paused_synthetic_github_source_moves_scheduler_lag_and_failed_run_counters() {
    with_scratch_db(|scratch| async move {
        let generation = crate::oidc_store::activate_policy(&scratch.pool, Some(&[0x4a; 32]), false)
            .await
            .unwrap()
            .unwrap();
        let mut access = AccessPolicy::new(ORIGIN, false, false).unwrap();
        access.oidc = Some(OidcSessionPolicy {
            issuer: "https://issuer.example.invalid".into(),
            acr: "fixture-mfa".into(),
            generation,
        });

        let paused = Arc::new(AtomicBool::new(false));
        let source_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let source_url = Url::parse(&format!(
            "http://{}/",
            source_listener.local_addr().unwrap()
        ))
        .unwrap();
        let source_router = SyntheticGitHub {
            paused: Arc::clone(&paused),
        }
        .router();
        let source_task = tokio::spawn(async move {
            axum::serve(source_listener, source_router).await.unwrap();
        });

        let workspace = access::random_token().unwrap();
        sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
            .bind(&workspace)
            .execute(&scratch.pool)
            .await
            .unwrap();

        let connection = Connection::fixture(
            workspace.clone(),
            AppCredentials::new(
                NonZeroU64::MIN,
                NonZeroU64::new(INSTALLATION_ID).unwrap(),
                crate::test_support::rsa_private_key_pem(),
            )
            .unwrap(),
            GitHubTransport::with_api(source_url).unwrap(),
        );
        let state = AppState {
            pool: scratch.pool.clone(),
            evidence_store: None,
            access,
            oidc: None,
            github: Some(Arc::new(connection)),
        };

        let mut tx = scratch.pool.begin().await.unwrap();
        schedules::configure(
            &mut tx,
            &workspace,
            Some(Scope {
                installation_id: NonZeroU64::new(INSTALLATION_ID).unwrap(),
                repository_id: NonZeroU64::new(REPOSITORY_ID).unwrap(),
            }),
            1,
            true,
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();

        let metrics_listener =
            MetricsListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0), None)
                .await
                .unwrap();
        let metrics_addr = metrics_listener.local_addr().unwrap();
        let metrics_server = metrics_listener.spawn(state.clone());
        let client = reqwest::Client::new();
        let scrape = || async {
            let body = client
                .get(format!("http://{metrics_addr}/metrics"))
                .send()
                .await
                .unwrap()
                .text()
                .await
                .unwrap();
            parse_metrics(&body)
        };
        let catch_up = CatchUpSettings {
            smallest_window: Duration::from_secs(1),
            backoff_min: Duration::from_secs(1),
            backoff_max: Duration::ZERO,
            incomplete_runs_alert: 1,
        };

        // Step 1: Complete one healthy scheduled collection while the synthetic GitHub source is up.
        let now = now_whole_seconds();
        sqlx::query(
            "UPDATE github_check_schedules
             SET start_at = $2, next_due_at = $3, lease_expires_at = NULL
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .bind(now - TimeDelta::minutes(70))
        .bind(now - TimeDelta::minutes(10))
        .execute(&scratch.pool)
        .await
        .unwrap();

        assert!(github_schedule::run_once(&state, &catch_up).await.unwrap());

        let healthy = scrape().await;
        let first_complete_ts = metric(
            &healthy,
            "open_compliance_connector_last_complete_collection_timestamp_seconds{connector=\"github\"}",
        );
        assert!(first_complete_ts > 0.0);
        assert_eq!(
            metric(
                &healthy,
                "open_compliance_connector_failed_runs_total{connector=\"github\"}"
            ),
            0.0
        );
        assert_eq!(
            metric(
                &healthy,
                "open_compliance_scheduler_lag_seconds{connector=\"github\"}"
            ),
            0.0
        );

        // Step 2: Pause the synthetic GitHub source and make the next slot due.
        paused.store(true, Ordering::Relaxed);
        let now = now_whole_seconds();
        sqlx::query(
            "UPDATE github_check_schedules
             SET next_due_at = $2, lease_expires_at = NULL
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .bind(now - TimeDelta::minutes(5))
        .execute(&scratch.pool)
        .await
        .unwrap();

        let overdue = scrape().await;
        assert!(
            metric(
                &overdue,
                "open_compliance_scheduler_lag_seconds{connector=\"github\"}"
            ) >= 240.0
        );
        assert_eq!(
            metric(
                &overdue,
                "open_compliance_due_work_queue{kind=\"connector_schedules\"}"
            ),
            1.0
        );

        // Scheduled run against the paused source records a failure; lag stays elevated even after
        // next_due_at advances, and failed_runs_total increments.
        assert!(github_schedule::run_once(&state, &catch_up).await.unwrap());
        let after_first_failure = scrape().await;
        assert_eq!(
            metric(
                &after_first_failure,
                "open_compliance_connector_failed_runs_total{connector=\"github\"}"
            ),
            1.0
        );
        assert!(
            metric(
                &after_first_failure,
                "open_compliance_scheduler_lag_seconds{connector=\"github\"}"
            ) >= 240.0
        );
        assert_eq!(
            metric(
                &after_first_failure,
                "open_compliance_due_work_queue{kind=\"collection_alerts\"}"
            ),
            1.0
        );

        // Step 3: Another due slot while still paused increments failed runs again.
        let now = now_whole_seconds();
        sqlx::query(
            "UPDATE github_check_schedules
             SET next_due_at = $2, lease_expires_at = NULL
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .bind(now - TimeDelta::minutes(3))
        .execute(&scratch.pool)
        .await
        .unwrap();
        assert!(github_schedule::run_once(&state, &catch_up).await.unwrap());
        let after_second_failure = scrape().await;
        assert_eq!(
            metric(
                &after_second_failure,
                "open_compliance_connector_failed_runs_total{connector=\"github\"}"
            ),
            2.0
        );

        // Step 4: Unpause the synthetic source and catch up; scheduler lag drops back to 0 while the
        // failed-runs counter stays monotonic.
        paused.store(false, Ordering::Relaxed);
        let now = now_whole_seconds();
        sqlx::query(
            "UPDATE github_check_schedules
             SET next_due_at = $2, lease_expires_at = NULL
             WHERE workspace_id = $1",
        )
        .bind(&workspace)
        .bind(now - TimeDelta::minutes(1))
        .execute(&scratch.pool)
        .await
        .unwrap();
        assert!(github_schedule::run_once(&state, &catch_up).await.unwrap());

        let recovered = scrape().await;
        assert_eq!(
            metric(
                &recovered,
                "open_compliance_scheduler_lag_seconds{connector=\"github\"}"
            ),
            0.0
        );
        assert!(
            metric(
                &recovered,
                "open_compliance_connector_last_complete_collection_timestamp_seconds{connector=\"github\"}"
            ) >= first_complete_ts
        );
        assert_eq!(
            metric(
                &recovered,
                "open_compliance_connector_failed_runs_total{connector=\"github\"}"
            ),
            2.0
        );

        metrics_server.shutdown().await;
        source_task.abort();
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn github_scheduler_lag_scopes_failed_runs_to_active_installation_and_repos() {
    with_scratch_db(|scratch| async move {
        let workspace = access::random_token().unwrap();
        sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
            .bind(&workspace)
            .execute(&scratch.pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO github_check_schedules
                 (workspace_id, installation_id, repository_id, start_at, interval_hours, enabled, next_due_at)
             VALUES
                 ($1, 2, NULL, statement_timestamp() - interval '30 minutes', 1, true, statement_timestamp() + interval '30 minutes')",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO github_repositories
                 (workspace_id, installation_id, repository_id, full_name, accessible, decision, reason, decided_name, decided_by_member_id, decided_at)
             VALUES
                 ($1, 2, 101, 'example/repo-a', true, 'out_of_scope', 'Retired service', 'example/repo-a', 'ops', statement_timestamp()),
                 ($1, 2, 102, 'example/repo-b', true, 'selected', NULL, 'example/repo-b', NULL, statement_timestamp())",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO github_collection_checkpoints
                 (workspace_id, installation_id, repository_id, checkpoint)
             VALUES ($1, 2, 102, statement_timestamp() - interval '10 minutes')",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();
        // Old failed run on the deselected (out_of_scope) repository.
        sqlx::query(
            "INSERT INTO github_scheduled_check_runs
                 (workspace_id, id, installation_id, repository_id, due_at, window_from, rule_version, outcome, complete, reason)
             VALUES
                 ($1, 1, 2, 101, statement_timestamp() - interval '2 hours', statement_timestamp() - interval '3 hours', 'v1', 'insufficient_evidence'::check_status, false, 'source_unavailable')",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();

        let state = AppState {
            pool: scratch.pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        };
        let lag_series = "open_compliance_scheduler_lag_seconds{connector=\"github\"}";
        let github_lag = || async {
            let snapshot = collect(&state).await.unwrap();
            let parsed = parse_metrics(&render(&snapshot));
            metric(&parsed, lag_series)
        };

        // 1. Out-of-scope repository failure must not keep GitHub scheduler lag above 0.
        assert_eq!(github_lag().await, 0.0);

        // 2. Failed run for the same repository ID on a different installation must not affect lag.
        sqlx::query(
            "INSERT INTO github_scheduled_check_runs
                 (workspace_id, id, installation_id, repository_id, due_at, window_from, rule_version, outcome, complete, reason)
             VALUES
                 ($1, 2, 99, 102, statement_timestamp() - interval '90 minutes', statement_timestamp() - interval '2 hours', 'v1', 'insufficient_evidence'::check_status, false, 'source_unavailable')",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();
        assert_eq!(github_lag().await, 0.0);

        // 3. A failed run on the active installation and selected repository surfaces lag
        //    (and only for that 15-minute failure, not the older 90-minute or 2-hour runs).
        sqlx::query(
            "INSERT INTO github_scheduled_check_runs
                 (workspace_id, id, installation_id, repository_id, due_at, window_from, rule_version, outcome, complete, reason)
             VALUES
                 ($1, 3, 2, 102, statement_timestamp() - interval '15 minutes', statement_timestamp() - interval '25 minutes', 'v1', 'insufficient_evidence'::check_status, false, 'source_unavailable')",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();
        let active_lag = github_lag().await;
        assert!(
            (800.0..1200.0).contains(&active_lag),
            "expected lag from 15-minute active failure, got {active_lag}"
        );

        // 4. Deselecting every repository (repo_count = 0) yields NULL failed_since and 0 lag.
        sqlx::query(
            "UPDATE github_repositories
             SET decision = 'out_of_scope',
                 reason = 'Temporarily excluded',
                 decided_by_member_id = 'ops',
                 decided_at = statement_timestamp()
             WHERE workspace_id = $1 AND installation_id = 2 AND repository_id = 102",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();
        assert_eq!(github_lag().await, 0.0);
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn bamboohr_and_deel_metrics_report_schedule_lag_complete_runs_failures_and_due_counts() {
    with_scratch_db(|scratch| async move {
        let workspace = access::random_token().unwrap();
        sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
            .bind(&workspace)
            .execute(&scratch.pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO bamboohr_check_schedules
                 (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
             VALUES ($1, 24, true, statement_timestamp() - interval '10 minutes', 'ops')",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO bamboohr_runs
                 (workspace_id, subdomain, trigger, started_at, finished_at, outcome, complete, roster_complete, check_id, receipt)
             VALUES
                 ($1, 'northwind', 'scheduled', statement_timestamp() - interval '2 hours', statement_timestamp() - interval '119 minutes', 'passed', true, true, 'bhr-ok', '{}'::jsonb),
                 ($1, 'northwind', 'scheduled', statement_timestamp() - interval '20 minutes', statement_timestamp() - interval '19 minutes', 'insufficient_evidence', false, false, 'bhr-fail', '{}'::jsonb)",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO deel_check_schedules
                 (workspace_id, interval_hours, enabled, next_due_at, updated_by_member_id)
             VALUES ($1, 24, true, statement_timestamp() - interval '5 minutes', 'ops')",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO deel_runs
                 (workspace_id, trigger, started_at, finished_at, outcome, complete, roster_complete, check_id, receipt)
             VALUES
                 ($1, 'scheduled', statement_timestamp() - interval '1 hour', statement_timestamp() - interval '59 minutes', 'passed', true, true, 'deel-ok', '{}'::jsonb),
                 ($1, 'scheduled', statement_timestamp() - interval '15 minutes', statement_timestamp() - interval '14 minutes', 'insufficient_evidence', false, false, 'deel-fail', '{}'::jsonb)",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();

        let state = AppState {
            pool: scratch.pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        };
        let snapshot = collect(&state).await.unwrap();
        let parsed = parse_metrics(&render(&snapshot));

        for connector in ["bamboohr", "deel"] {
            assert!(
                metric(
                    &parsed,
                    &format!("open_compliance_scheduler_lag_seconds{{connector=\"{connector}\"}}")
                ) >= 600.0,
                "{connector} lag"
            );
            assert!(
                metric(
                    &parsed,
                    &format!(
                        "open_compliance_connector_last_complete_collection_timestamp_seconds{{connector=\"{connector}\"}}"
                    )
                ) > 0.0,
                "{connector} last complete"
            );
            assert_eq!(
                metric(
                    &parsed,
                    &format!(
                        "open_compliance_connector_failed_runs_total{{connector=\"{connector}\"}}"
                    )
                ),
                1.0,
                "{connector} failed runs"
            );
        }
        assert_eq!(
            metric(
                &parsed,
                "open_compliance_due_work_queue{kind=\"connector_schedules\"}"
            ),
            2.0,
            "bamboohr + deel due schedules"
        );
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn ops_metrics_report_people_joins_runs() {
    with_scratch_db(|scratch| async move {
        let workspace = access::random_token().unwrap();
        sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
            .bind(&workspace)
            .execute(&scratch.pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO people_joins_runs
                 (workspace_id, requested_by_member_id, started_at, finished_at, complete, receipt)
             VALUES
                 ($1, 'ops', statement_timestamp() - interval '1 hour', statement_timestamp() - interval '59 minutes', true, '{}'::jsonb),
                 ($1, 'ops', statement_timestamp() - interval '10 minutes', statement_timestamp() - interval '9 minutes', false, '{}'::jsonb)",
        )
        .bind(&workspace)
        .execute(&scratch.pool)
        .await
        .unwrap();

        let state = AppState {
            pool: scratch.pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        };
        let snapshot = collect(&state).await.unwrap();
        let parsed = parse_metrics(&render(&snapshot));

        assert_eq!(
            metric(
                &parsed,
                "open_compliance_scheduler_lag_seconds{connector=\"people_joins\"}"
            ),
            0.0
        );
        assert!(
            metric(
                &parsed,
                "open_compliance_connector_last_complete_collection_timestamp_seconds{connector=\"people_joins\"}"
            ) > 0.0
        );
        assert_eq!(
            metric(
                &parsed,
                "open_compliance_connector_failed_runs_total{connector=\"people_joins\"}"
            ),
            1.0
        );
    })
    .await;
}
