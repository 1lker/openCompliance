use std::{
    fs,
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    panic::AssertUnwindSafe,
    path::Path,
    sync::Arc,
    time::Duration,
};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{HeaderMap, HeaderValue, Request, StatusCode, header},
};
use futures_util::FutureExt;
use open_compliance_core::scratch_database::ScratchDatabase;
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;

use super::*;
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
};

const ORIGIN: &str = "http://127.0.0.1:3000";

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
