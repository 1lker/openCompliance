use std::{fs, os::unix::fs::PermissionsExt, sync::Arc};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{HeaderMap, HeaderName, Method, Request, StatusCode, header},
    response::IntoResponse,
    routing::get,
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    evidence_documents::{ImportFileError, settings::DocumentLimits, verify_import_file},
    evidence_store::{self, EvidenceStore},
    google_routes,
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const PERMISSIONS_POLICY: HeaderName = HeaderName::from_static("permissions-policy");
const SANDBOX_CSP: &str = "sandbox; default-src 'none'";
const OAUTH_CALLBACK_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";

/// How long a request waits for the pool that never connects.
const REFUSED_CONNECTION_WAIT: std::time::Duration = std::time::Duration::from_millis(250);

fn lazy_pool() -> PgPool {
    PgPoolOptions::new()
        .acquire_timeout(REFUSED_CONNECTION_WAIT)
        .connect_lazy("postgres://unused@127.0.0.1:9/unused")
        .unwrap()
}

fn collect_base_security_header_failures(headers: &HeaderMap, label: &str) -> Vec<String> {
    let mut failures = Vec::new();
    if headers
        .get(header::X_CONTENT_TYPE_OPTIONS)
        .and_then(|v| v.to_str().ok())
        != Some("nosniff")
    {
        failures.push(format!("{label}: missing X-Content-Type-Options: nosniff"));
    }
    if headers
        .get(header::X_FRAME_OPTIONS)
        .and_then(|v| v.to_str().ok())
        != Some("DENY")
    {
        failures.push(format!("{label}: missing X-Frame-Options: DENY"));
    }
    if headers
        .get(header::REFERRER_POLICY)
        .and_then(|v| v.to_str().ok())
        != Some("same-origin")
    {
        failures.push(format!("{label}: missing Referrer-Policy: same-origin"));
    }
    if headers
        .get(&PERMISSIONS_POLICY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .is_empty()
    {
        failures.push(format!("{label}: missing Permissions-Policy header"));
    }
    if headers.contains_key(header::STRICT_TRANSPORT_SECURITY) {
        failures.push(format!(
            "{label}: plain-HTTP API must not emit Strict-Transport-Security"
        ));
    }
    failures
}

fn assert_base_security_headers(headers: &HeaderMap, label: &str) {
    let failures = collect_base_security_header_failures(headers, label);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn collect_app_csp_failures(headers: &HeaderMap, label: &str) -> Vec<String> {
    let mut failures = Vec::new();
    let csp = headers
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    for directive in [
        "default-src 'none'",
        "script-src 'self'",
        "style-src 'self'",
        "font-src 'self'",
        "img-src 'self'",
        "connect-src 'self' blob:",
        "object-src 'none'",
        "base-uri 'none'",
        "frame-ancestors 'none'",
        "form-action 'self'",
    ] {
        if !csp.contains(directive) {
            failures.push(format!("{label}: CSP `{csp}` is missing `{directive}`"));
        }
    }
    if csp.contains("sandbox") {
        failures.push(format!(
            "{label}: non-download CSP `{csp}` should not sandbox the app"
        ));
    }
    failures
}

fn assert_app_csp(headers: &HeaderMap, label: &str) {
    let failures = collect_app_csp_failures(headers, label);
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

fn assert_attachment_headers(headers: &HeaderMap, expected_name_part: &str, label: &str) {
    let disposition = headers
        .get(header::CONTENT_DISPOSITION)
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        disposition.starts_with("attachment; filename=\"")
            && disposition.contains(expected_name_part)
            && disposition.contains("; filename*=UTF-8''"),
        "{label}: unexpected Content-Disposition `{disposition}`"
    );
    assert_base_security_headers(headers, label);
    assert_eq!(
        headers
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(SANDBOX_CSP),
        "{label}: attachment must keep strict sandbox CSP"
    );
}

async fn send(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> axum::response::Response {
    let mut builder = Request::builder().method(method.clone()).uri(path);
    if method != Method::GET && method != Method::HEAD {
        builder = builder.header(header::ORIGIN, ORIGIN);
    }
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let request = match body {
        Some(value) => builder
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(value.to_string()))
            .unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    app.clone().oneshot(request).await.unwrap()
}

async fn call_json(
    app: &Router,
    method: Method,
    path: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let response = send(app, method, path, cookie, body).await;
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let parsed = serde_json::from_slice(&bytes)
        .unwrap_or_else(|_| json!({ "raw": String::from_utf8_lossy(&bytes).into_owned() }));
    (status, parsed)
}

async fn sign_in(app: &Router, pool: &PgPool, workspace: &str, member: &str, role: Role) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    let response = send(
        app,
        Method::POST,
        "/api/session",
        None,
        Some(json!({ "code": code })),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

fn percent_encode_query(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-_.~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

#[tokio::test]
async fn security_headers_on_app_page_assets_and_api_responses() {
    let dist = tempfile::tempdir().unwrap();
    fs::write(
        dist.path().join("index.html"),
        "<!doctype html><div id=root></div>",
    )
    .unwrap();
    fs::create_dir(dist.path().join("assets")).unwrap();
    fs::write(dist.path().join("assets/app.js"), "console.log('ok');").unwrap();

    let state = AppState {
        pool: lazy_pool(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let google_config = google_routes::Config::fixture(
        "workspace-security-headers".to_owned(),
        "/run/secrets/google_client_secret",
    );
    let app = crate::app(state, dist.path()).layer(Extension(google_config));

    let mut failures = Vec::new();
    for (path, expected_status) in [
        ("/", StatusCode::OK),
        ("/controls", StatusCode::OK),
        ("/assets/app.js", StatusCode::OK),
        ("/assets/missing.js", StatusCode::NOT_FOUND),
        ("/api/authentication", StatusCode::OK),
        ("/api/does-not-exist", StatusCode::NOT_FOUND),
        ("/api/v1/status", StatusCode::UNAUTHORIZED),
    ] {
        let response = send(&app, Method::GET, path, None, None).await;
        assert_eq!(response.status(), expected_status, "{path}");
        failures.extend(collect_base_security_header_failures(
            response.headers(),
            path,
        ));
        failures.extend(collect_app_csp_failures(response.headers(), path));
        if matches!(path, "/" | "/controls") {
            // Without it a browser keeps showing the old interface after an update.
            assert_eq!(
                response.headers().get(header::CACHE_CONTROL),
                Some(&header::HeaderValue::from_static("no-cache")),
                "{path}"
            );
        }
        if path == "/controls" {
            let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
            assert!(
                String::from_utf8_lossy(&body).contains("<div id=root></div>"),
                "/controls should serve the SPA index.html fallback"
            );
        }
    }

    // Even when AccessPolicy is configured for an https:// public origin, the plain-HTTP API
    // server itself does not terminate TLS and must not emit Strict-Transport-Security.
    let https_origin_state = AppState {
        pool: lazy_pool(),
        evidence_store: None,
        access: AccessPolicy::new("https://compliance.example.test", false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let https_origin_app = crate::app(https_origin_state, dist.path());
    for (path, expected_status) in [
        ("/", StatusCode::OK),
        ("/api/authentication", StatusCode::OK),
    ] {
        let response = send(&https_origin_app, Method::GET, path, None, None).await;
        assert_eq!(response.status(), expected_status, "https-origin {path}");
        let label = format!("https-origin {path}");
        failures.extend(collect_base_security_header_failures(
            response.headers(),
            &label,
        ));
        failures.extend(collect_app_csp_failures(response.headers(), &label));
    }

    assert!(failures.is_empty(), "{}", failures.join("\n"));

    // OAuth callback confirmation pages keep their explicit Referrer-Policy: origin and stricter CSP.
    let valid_state = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let path =
        format!("/api/connectors/google-workspace/callback?state={valid_state}&code=valid-code");
    let response = send(&app, Method::GET, &path, None, None).await;
    assert_eq!(response.status(), StatusCode::OK, "{path}");
    assert_eq!(
        response
            .headers()
            .get(header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("origin"),
        "{path}: callback must keep Referrer-Policy: origin"
    );
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(OAUTH_CALLBACK_CSP),
        "{path}: callback must keep its stricter CSP"
    );
    assert_eq!(
        response
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff"),
        "{path}"
    );
    assert_eq!(
        response
            .headers()
            .get(header::X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("DENY"),
        "{path}"
    );
    assert!(
        response.headers().contains_key(&PERMISSIONS_POLICY),
        "{path}"
    );
    assert!(
        !response
            .headers()
            .contains_key(header::STRICT_TRANSPORT_SECURITY),
        "{path}: plain-HTTP API must not emit Strict-Transport-Security"
    );
}

#[tokio::test]
async fn oidc_sign_in_headers_preserve_origin_and_allow_only_configured_issuer_in_form_action() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let idp_origin = format!("http://{}", listener.local_addr().unwrap());
    let issuer = format!("{idp_origin}/realms/fixture");
    let discovery_issuer = issuer.clone();
    let idp = Router::new()
        .route(
            "/realms/fixture/.well-known/openid-configuration",
            get(move || async move {
                (
                    [(header::CONTENT_TYPE, "application/json")],
                    format!(
                        r#"{{
                            "issuer":"{discovery_issuer}",
                            "authorization_endpoint":"{discovery_issuer}/protocol/openid-connect/auth",
                            "token_endpoint":"{discovery_issuer}/protocol/openid-connect/token",
                            "jwks_uri":"{discovery_issuer}/protocol/openid-connect/certs",
                            "response_types_supported":["code"],
                            "subject_types_supported":["public"],
                            "id_token_signing_alg_values_supported":["HS256"]
                        }}"#
                    ),
                )
                    .into_response()
            }),
        )
        .route(
            "/realms/fixture/protocol/openid-connect/certs",
            get(|| async {
                ([(header::CONTENT_TYPE, "application/json")], r#"{"keys":[]}"#).into_response()
            }),
        );
    let server = tokio::spawn(async move { axum::serve(listener, idp).await.unwrap() });

    let provider = crate::oidc_provider::Provider::discover(crate::oidc_provider::Config {
        issuer: &issuer,
        client_id: "fixture-client",
        client_secret: Some("synthetic-client-secret-for-test-only"),
        redirect_uri: "http://127.0.0.1:3000/api/oidc/callback",
        required_acr: Some("2"),
        allow_loopback_http: true,
    })
    .await
    .unwrap();
    server.abort();

    let dist = tempfile::tempdir().unwrap();
    fs::write(
        dist.path().join("index.html"),
        "<!doctype html><div id=root></div>",
    )
    .unwrap();

    let mut access = AccessPolicy::new(ORIGIN, false, false).unwrap();
    access.oidc = Some(access::OidcSessionPolicy {
        issuer,
        acr: "2".to_owned(),
        generation: 1,
    });
    let state = AppState {
        pool: lazy_pool(),
        evidence_store: None,
        access,
        oidc: Some(Arc::new(provider)),
        github: None,
    };
    let app = crate::app(state, dist.path());

    let expected_csp = format!(
        "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' blob:; connect-src 'self' blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' https://github.com {idp_origin}"
    );
    for path in ["/", "/api/authentication"] {
        let response = send(&app, Method::GET, path, None, None).await;
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_base_security_headers(response.headers(), path);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_SECURITY_POLICY)
                .and_then(|v| v.to_str().ok()),
            Some(expected_csp.as_str()),
            "{path}: CSP must allow only the configured OIDC authorization origin in form-action without widening anything else"
        );
    }

    // Origin: null (what browsers emit on form POST under Referrer-Policy: no-referrer, or from
    // sandboxed/opaque contexts) must still be refused by /api/oidc/start.
    let null_origin = app
        .clone()
        .oneshot(
            Request::post("/api/oidc/start")
                .header(header::ORIGIN, "null")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
                .body(Body::from("workspaceId=default"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(null_origin.status(), StatusCode::FORBIDDEN);
    let body = to_bytes(null_origin.into_body(), 16 * 1024).await.unwrap();
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["error"], "origin_not_allowed");

    // /api/oidc/callback refusals keep Referrer-Policy: no-referrer so callback query parameters
    // (`state`, `code`) are never echoed in same-origin Referer headers.
    let callback_refusal = send(
        &app,
        Method::GET,
        "/api/oidc/callback?state=invalid&code=invalid",
        None,
        None,
    )
    .await;
    assert_eq!(callback_refusal.status(), StatusCode::SEE_OTHER);
    // Also a sign-in cancelled at the provider, which comes back without a code.
    let cancelled = send(
        &app,
        Method::GET,
        "/api/oidc/callback?state=invalid&error=access_denied",
        None,
        None,
    )
    .await;
    for refusal in [&callback_refusal, &cancelled] {
        assert_eq!(refusal.headers()[header::LOCATION], "/?signIn=not_finished");
    }
    assert_eq!(
        callback_refusal
            .headers()
            .get(header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer"),
        "/api/oidc/callback refusal must keep Referrer-Policy: no-referrer"
    );
    assert_eq!(
        callback_refusal
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("nosniff"),
        "/api/oidc/callback refusal"
    );
    assert_eq!(
        callback_refusal
            .headers()
            .get(header::X_FRAME_OPTIONS)
            .and_then(|v| v.to_str().ok()),
        Some("DENY"),
        "/api/oidc/callback refusal"
    );
    assert!(
        callback_refusal.headers().contains_key(&PERMISSIONS_POLICY),
        "/api/oidc/callback refusal"
    );
    assert_eq!(
        callback_refusal
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(expected_csp.as_str()),
        "/api/oidc/callback refusal"
    );
    assert!(
        !callback_refusal
            .headers()
            .contains_key(header::STRICT_TRANSPORT_SECURITY),
        "/api/oidc/callback refusal: plain-HTTP API must not emit Strict-Transport-Security"
    );

    // Without OIDC configured, form-action stays strictly restricted to 'self' and GitHub.
    let no_oidc_state = AppState {
        pool: lazy_pool(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let no_oidc_app = crate::app(no_oidc_state, dist.path());
    let no_oidc_response = send(&no_oidc_app, Method::GET, "/", None, None).await;
    assert_eq!(no_oidc_response.status(), StatusCode::OK);
    assert_eq!(
        no_oidc_response
            .headers()
            .get(header::CONTENT_SECURITY_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some(
            "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' blob:; connect-src 'self' blob:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self' https://github.com"
        ),
    );

    // Even when OIDC is disabled (404), /api/oidc/callback keeps Referrer-Policy: no-referrer.
    let callback_404 = send(
        &no_oidc_app,
        Method::GET,
        "/api/oidc/callback?state=invalid&code=invalid",
        None,
        None,
    )
    .await;
    assert_eq!(callback_404.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        callback_404
            .headers()
            .get(header::REFERRER_POLICY)
            .and_then(|v| v.to_str().ok()),
        Some("no-referrer"),
        "/api/oidc/callback 404 refusal must keep Referrer-Policy: no-referrer"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn upload_refuses_path_like_file_names_and_download_keeps_stricter_csp() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let store_dir = tempfile::tempdir().unwrap();
    fs::set_permissions(store_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(store_dir.path().to_path_buf()).unwrap();
    let dist = tempfile::tempdir().unwrap();
    fs::write(dist.path().join("index.html"), "<!doctype html>").unwrap();

    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: Some(store),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, dist.path());
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator).await;

    let pdf_bytes = b"%PDF-1.7\n% minimal synthetic fixture\n".to_vec();
    let sha256 = format!("sha256:{}", evidence_store::sha256(&pdf_bytes));
    let limits = DocumentLimits::default();

    let refused_names = [
        "../outside.pdf",
        "..\\outside.pdf",
        "nested/outside.pdf",
        "nested\\outside.pdf",
        "/outside.pdf",
        "\\outside.pdf",
        "/",
        "\\",
        ".",
        "..",
        "...",
        " .. ",
        ". .",
        "report.pdf\r\n",
        "\treport.pdf",
        "CON",
        "con.pdf",
        "NUL.txt",
        "COM1.pdf",
        "lpt9.pdf",
    ];
    for (index, bad_name) in refused_names.iter().enumerate() {
        assert_eq!(
            verify_import_file(&limits, bad_name, &pdf_bytes).err(),
            Some(ImportFileError::UnsafeFileName),
            "verify_import_file should refuse {bad_name:?}"
        );
        let uri = format!(
            "/api/documents?workspaceId={workspace}&memberId=operator&requestId=bad-name-{index}&title=Fixture&classification=internal&ownerMemberId=operator&fileName={}&sha256={sha256}",
            percent_encode_query(bad_name),
        );
        let response = app
            .clone()
            .oneshot(
                Request::post(&uri)
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::COOKIE, &operator)
                    .header(header::CONTENT_TYPE, "application/pdf")
                    .body(Body::from(pdf_bytes.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(
            (status, body),
            (
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid_request", "field": "fileName", "problem": "invalid" })
            ),
            "POST /api/documents should refuse {bad_name:?}"
        );
    }

    // Valid upload trims ordinary spaces and downloads with strict sandbox CSP + full security headers.
    let valid_uri = format!(
        "/api/documents?workspaceId={workspace}&memberId=operator&requestId=clean-doc&title=Clean&classification=internal&ownerMemberId=operator&fileName={}&sha256={sha256}",
        percent_encode_query(" clean-report.pdf "),
    );
    let uploaded = app
        .clone()
        .oneshot(
            Request::post(&valid_uri)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &operator)
                .header(header::CONTENT_TYPE, "application/pdf")
                .body(Body::from(pdf_bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(uploaded.status(), StatusCode::CREATED);
    let uploaded_json: Value =
        serde_json::from_slice(&to_bytes(uploaded.into_body(), 64 * 1024).await.unwrap()).unwrap();
    assert_eq!(uploaded_json["version"]["fileName"], "clean-report.pdf");
    let doc_id = uploaded_json["document"]["id"].as_str().unwrap().to_owned();
    let download_path = format!("/api/documents/{doc_id}/versions/1/download");

    let downloaded = send(&app, Method::GET, &download_path, Some(&operator), None).await;
    assert_eq!(downloaded.status(), StatusCode::OK);
    assert_attachment_headers(downloaded.headers(), "clean-report.pdf", &download_path);

    // Pre-existing rows with path separators or Windows reserved device names are sanitized in Content-Disposition.
    for (legacy_name, expected_name) in [
        ("../outside.pdf", "outside.pdf"),
        ("..\\outside.pdf", "outside.pdf"),
        ("CON.pdf", "download"),
    ] {
        sqlx::query(
            "UPDATE evidence_document_versions SET file_name = $1
             WHERE workspace_id = $2 AND document_id = $3 AND version = 1",
        )
        .bind(legacy_name)
        .bind(&workspace)
        .bind(doc_id.parse::<i64>().unwrap())
        .execute(&pool)
        .await
        .unwrap();

        let response = send(&app, Method::GET, &download_path, Some(&operator), None).await;
        assert_eq!(response.status(), StatusCode::OK, "{legacy_name}");
        assert_attachment_headers(response.headers(), expected_name, legacy_name);
        let disposition = response.headers()[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap();
        let lower = disposition.to_ascii_lowercase();
        assert!(
            !disposition.contains('/')
                && !disposition.contains('\\')
                && !lower.contains("%2f")
                && !lower.contains("%5c")
                && !disposition.contains(".."),
            "{legacy_name}: Content-Disposition still carries path traversal `{disposition}`"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn platform_migration_endpoints_refuse_dot_only_and_unsafe_file_names() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let dist = tempfile::tempdir().unwrap();
    fs::write(dist.path().join("index.html"), "<!doctype html>").unwrap();

    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state, dist.path());

    // Unauthenticated session-guarded API route returns 401 with all security headers and no HSTS.
    let unauthenticated = send(&app, Method::GET, "/api/controls", None, None).await;
    assert_eq!(
        unauthenticated.status(),
        StatusCode::UNAUTHORIZED,
        "GET /api/controls without a session should return 401"
    );
    assert_base_security_headers(unauthenticated.headers(), "GET /api/controls (401)");
    assert_app_csp(unauthenticated.headers(), "GET /api/controls (401)");

    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator).await;
    let refused_names = [
        ".",
        "..",
        "...",
        " .. ",
        ". .",
        "archive.tar.gz\r\n",
        "CON.tar.gz",
        "nul",
    ];
    for (index, bad_name) in refused_names.iter().enumerate() {
        let (status, body) = call_json(
            &app,
            Method::POST,
            "/api/migrations/uploads",
            Some(&operator),
            Some(json!({
                "sourcePlatform": "drata",
                "fileName": bad_name,
            })),
        )
        .await;
        assert_eq!(
            (status, body),
            (
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid_request" })
            ),
            "POST /api/migrations/uploads should refuse {bad_name:?}"
        );

        let encoded = percent_encode_query(bad_name);
        let preview_uri =
            format!("/api/migrations/preview?sourcePlatform=drata&fileName={encoded}");
        let (status, body) =
            call_json(&app, Method::POST, &preview_uri, Some(&operator), None).await;
        assert_eq!(
            (status, body),
            (
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid_request" })
            ),
            "POST /api/migrations/preview should refuse {bad_name:?}"
        );

        let run_uri = format!(
            "/api/migrations?workspaceId={workspace}&memberId=operator&requestId=mig-bad-{index}&sourcePlatform=drata&fileName={encoded}",
        );
        let (status, body) = call_json(&app, Method::POST, &run_uri, Some(&operator), None).await;
        assert_eq!(
            (status, body),
            (
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid_request" })
            ),
            "POST /api/migrations should refuse {bad_name:?}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_export_route_sets_attachment_nosniff_and_sandbox_csp() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let dist = tempfile::tempdir().unwrap();
    fs::write(dist.path().join("index.html"), "<!doctype html>").unwrap();

    let workspace = access::random_token().unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::handoff_package::signed_app(state, dist.path());
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator).await;
    let _reviewer = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer).await;
    let _participant = sign_in(&app, &pool, &workspace, "staff", Role::Participant).await;

    let today: chrono::NaiveDate =
        sqlx::query_scalar("SELECT (statement_timestamp() AT TIME ZONE 'UTC')::date")
            .fetch_one(&pool)
            .await
            .unwrap();
    let today_str = today.format("%Y-%m-%d").to_string();
    let actor_binding = json!({ "workspaceId": workspace, "memberId": "operator" });

    // 1. Workspace activity export
    let resp = send(
        &app,
        Method::GET,
        "/api/workspace/activity/export?format=csv",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_attachment_headers(
        resp.headers(),
        "workspace-activity",
        "workspace activity export",
    );

    // 2. Data subject requests export
    let resp = send(
        &app,
        Method::POST,
        "/api/data-subject-requests/export",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-12-31",
        })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_attachment_headers(
        resp.headers(),
        "data-subject-requests-2026-01-01-to-2026-12-31.json",
        "data subject requests export",
    );

    // 3. Processing activities: direct export, saved export download, engagement saved export download
    let (status, act) = call_json(
        &app,
        Method::POST,
        "/api/processing-activities",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pa-1",
            "name": "Account onboarding",
            "purpose": "Provision customer accounts",
            "role": "controller",
            "legalBasis": "contract",
            "categoriesOfDataSubjects": ["Customers"],
            "categoriesOfPersonalData": ["Email"],
            "specialCategories": false,
            "largeScale": false,
            "recipients": ["Support"],
            "thirdCountryTransfers": null,
            "transferSafeguard": null,
            "retentionPeriod": "3 years",
            "ownerMemberId": "operator",
            "reviewIntervalDays": 365,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{act}");

    let resp = send(
        &app,
        Method::GET,
        "/api/processing-activities/export?role=controller&format=csv",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_attachment_headers(
        resp.headers(),
        "processing-activities-controller",
        "processing activities direct export",
    );

    let (status, saved_export) = call_json(
        &app,
        Method::POST,
        "/api/processing-activities/exports",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pa-exp-1",
            "role": "controller",
            "format": "csv",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{saved_export}");
    let pa_export_id = saved_export["export"]["id"].as_str().unwrap().to_owned();

    let resp = send(
        &app,
        Method::GET,
        &format!("/api/processing-activities/exports/{pa_export_id}/download"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_attachment_headers(
        resp.headers(),
        &format!("processing-activities-controller-export-{pa_export_id}.csv"),
        "processing activities saved export download",
    );

    // 4. Applicability statement export
    let (status, control) = call_json(
        &app,
        Method::POST,
        "/api/controls",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "ctrl-1",
            "title": "Release review",
            "objective": "Review releases",
            "scope": "Production",
            "ownerMemberId": "operator",
            "applicability": "excluded",
            "applicabilityRationale": "Synthetic test scope.",
            "nextReviewOn": "2027-03-01",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{control}");
    let control_id = control["control"]["id"].as_str().unwrap().to_owned();

    let (status, statement) = call_json(
        &app,
        Method::POST,
        "/api/program/applicability-statements",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "stmt-1",
            "title": "Annual statement",
            "entries": [{
                "controlId": control_id,
                "controlRevision": 1,
                "implementationStatus": "not_implemented",
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{statement}");
    let stmt_id = statement["statement"]["id"].as_str().unwrap().to_owned();

    let resp = send(
        &app,
        Method::POST,
        &format!("/api/program/applicability-statements/{stmt_id}/export"),
        Some(&operator),
        Some(actor_binding.clone()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_attachment_headers(
        resp.headers(),
        &format!("applicability-statement-{stmt_id}.json"),
        "applicability statement export",
    );

    // 5. ISO 27001 SoA version export
    let (status, soa_draft) = call_json(
        &app,
        Method::POST,
        "/api/iso-27001/soa-versions",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "soa-draft-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{soa_draft}");
    let soa_id = soa_draft["version"]["id"].as_str().unwrap().to_owned();
    let (status, soa_decided) = call_json(
        &app,
        Method::PUT,
        &format!("/api/iso-27001/soa-versions/{soa_id}"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "entries": [{
                "annexACode": "A.5.1",
                "applicable": true,
                "implementationStatus": "implemented",
            }],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{soa_decided}");
    let (status, soa_approved) = call_json(
        &app,
        Method::POST,
        &format!("/api/iso-27001/soa-versions/{soa_id}/approve"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "soa-approve-1",
            "expectedRevision": 2,
            "singleOperator": true,
            "approvalNote": "Approved for export header check.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{soa_approved}");

    let resp = send(
        &app,
        Method::POST,
        &format!("/api/iso-27001/soa-versions/{soa_id}/export"),
        Some(&operator),
        Some(actor_binding.clone()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_attachment_headers(
        resp.headers(),
        "iso-27001-soa-v1.json",
        "iso 27001 soa export",
    );
    for (format, language) in [
        ("docx", "en"),
        ("docx", "tr"),
        ("docx", "de"),
        ("docx", "fr"),
        ("docx", "es"),
        ("docx", "it"),
        ("docx", "pt-BR"),
        ("docx", "nl"),
        ("docx", "ja"),
        ("pdf", "tr"),
        ("pdf", "ja"),
    ] {
        let mut request = actor_binding.clone();
        request["format"] = json!(format);
        request["language"] = json!(language);
        let resp = send(
            &app,
            Method::POST,
            &format!("/api/iso-27001/soa-versions/{soa_id}/export"),
            Some(&operator),
            Some(request),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK, "{format} in {language}");
        assert_attachment_headers(
            resp.headers(),
            &format!("iso-27001-soa-v1.{format}"),
            "iso 27001 soa document export",
        );
    }

    // 6. Risk assessment snapshot export
    let (status, snap) = call_json(
        &app,
        Method::POST,
        "/api/program/risks/snapshots",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "risk-snap-1",
            "title": "Risk snapshot",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{snap}");
    let snap_id = snap["snapshot"]["id"].as_str().unwrap().to_owned();

    let resp = send(
        &app,
        Method::POST,
        &format!("/api/program/risks/snapshots/{snap_id}/export"),
        Some(&operator),
        Some(actor_binding.clone()),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_attachment_headers(
        resp.headers(),
        &format!("risk-assessment-snapshot-{snap_id}.json"),
        "risk snapshot export",
    );

    // 7. Check export
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'chk-hdr', 'Synthetic check', 'Fixture', 'manual/case', '2026-01-15T00:00:00Z', 'passed', 'Fixture')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let resp = send(
        &app,
        Method::POST,
        "/api/checks/chk-hdr/export",
        Some(&operator),
        Some(json!({ "workspaceId": workspace })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_attachment_headers(resp.headers(), "evidence.json", "check export");

    // 8. Policy revision export, policy roster export, and distribution round export
    let (status, policy) = call_json(
        &app,
        Method::POST,
        "/api/program/policies",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pol-1",
            "title": "Access Policy",
            "content": "Access is reviewed yearly.",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{policy}");
    let policy_id = policy["revision"]["policyId"].as_str().unwrap().to_owned();

    let (status, _) = call_json(
        &app,
        Method::POST,
        &format!("/api/program/policies/{policy_id}/revisions/1/submit"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pol-sub-1",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, _) = call_json(
        &app,
        Method::POST,
        &format!("/api/program/policies/{policy_id}/revisions/1/review"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pol-rev-1",
            "decision": "approved",
            "reason": "Ready.",
            "singleOperator": true,
            "effectiveFrom": today_str,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let resp = send(
        &app,
        Method::GET,
        &format!("/api/program/policies/{policy_id}/revisions/1/export"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_attachment_headers(
        resp.headers(),
        &format!("policy-{policy_id}-revision-1.md"),
        "policy revision export",
    );

    let (status, round) = call_json(
        &app,
        Method::POST,
        &format!("/api/program/policies/{policy_id}/distribution/rounds"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "pol-round-1",
            "trigger": "initial",
            "memberIds": ["staff"],
            "dueDays": 14,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{round}");
    let round_id = round["round"]["id"].as_str().unwrap().to_owned();

    let resp = send(
        &app,
        Method::GET,
        &format!("/api/program/policies/{policy_id}/revisions/1/roster/export?format=csv"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_attachment_headers(
        resp.headers(),
        &format!("policy-{policy_id}-r1-roster-"),
        "policy roster export",
    );

    let resp = send(
        &app,
        Method::GET,
        &format!(
            "/api/program/policies/{policy_id}/distribution/rounds/{round_id}/export?format=csv"
        ),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_attachment_headers(
        resp.headers(),
        &format!("policy-{policy_id}-r1-round-1.csv"),
        "policy distribution round export",
    );

    // 9. Audit engagement: handoff ZIP export, engagement policy roster export, and engagement processing export download
    let (status, eng) = call_json(
        &app,
        Method::POST,
        "/api/audit-engagements",
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "requestId": "eng-1",
            "title": "Security headers check engagement",
            "reviewerMemberId": "auditor",
            "periodFrom": "2026-01-01",
            "periodUntil": "2026-12-31",
            "accessStartsOn": "2026-01-01",
            "accessEndsOn": "2999-12-31",
            "selections": [],
            "policyRosterSelections": [
                { "policyId": policy_id, "revision": 1, "asOfOn": today_str, "roundId": round_id }
            ],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{eng}");
    let eng_id = eng["id"].as_str().unwrap().to_owned();
    let (status, eng_detail) = call_json(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{eng_detail}");
    let roster_id = eng_detail["policyRosters"][0]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, _) = call_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/processing-activity-exports"),
        Some(&operator),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "operator",
            "exportId": pa_export_id,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let resp = send(
        &app,
        Method::GET,
        &format!(
            "/api/audit-engagements/{eng_id}/processing-activity-exports/{pa_export_id}/download"
        ),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_attachment_headers(
        resp.headers(),
        &format!("processing-activities-controller-export-{pa_export_id}.csv"),
        "engagement processing activity export download",
    );

    let resp = send(
        &app,
        Method::GET,
        &format!("/api/audit-engagements/{eng_id}/policy-rosters/{roster_id}/export?format=csv"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_attachment_headers(
        resp.headers(),
        &format!("policy-{policy_id}-r1-roster-"),
        "engagement policy roster export",
    );

    let (status, released) = call_json(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/release"),
        Some(&operator),
        Some(actor_binding.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");

    let resp = send(
        &app,
        Method::POST,
        &format!("/api/audit-engagements/{eng_id}/export"),
        Some(&operator),
        Some(actor_binding),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_attachment_headers(
        resp.headers(),
        "open-compliance-audit-handoff.zip",
        "audit handoff zip export",
    );

    // 10. Google Workspace directory run export
    let receipt = json!({
        "customerId": "C1",
        "selectedUserIds": ["123"],
        "coverage": "incomplete",
        "sourceError": "scope_denied",
        "check": {
            "ruleVersion": open_compliance_google_workspace::RULE_VERSION,
            "outcome": "insufficient_evidence",
        },
        "observations": [],
    });
    let run_id: i64 = sqlx::query_scalar(
        "INSERT INTO google_directory_runs (workspace_id, member_id, receipt)
         VALUES ($1, 'operator', $2) RETURNING id",
    )
    .bind(&workspace)
    .bind(&receipt)
    .fetch_one(&pool)
    .await
    .unwrap();
    let resp = send(
        &app,
        Method::POST,
        &format!("/api/connectors/google-workspace/runs/{run_id}/export"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_attachment_headers(
        resp.headers(),
        "google-directory-run.json",
        "google workspace run export",
    );

    // 11. Connector check record export
    let scope =
        open_compliance_google_workspace::Scope::new("C03northwind".into(), vec!["201".into()])
            .unwrap();
    let recorded_at = chrono::DateTime::parse_from_rfc3339("2026-11-25T09:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    let observation = open_compliance_google_workspace::AccountObservation {
        user_id: "201".into(),
        customer_id: "C03northwind".into(),
        super_admin: true,
        suspended: false,
        archived: false,
        enrolled: true,
        enforced: true,
        primary_email: None,
        name: None,
    };
    let result = crate::connector_contract::google::result(
        &scope,
        recorded_at,
        recorded_at,
        &[observation],
        None,
    );
    let mut tx = pool.begin().await.unwrap();
    let connector_check_id = crate::connector_contract::store::record(&mut tx, &workspace, &result)
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let resp = send(
        &app,
        Method::POST,
        &format!("/api/checks/{connector_check_id}/connector-record"),
        Some(&operator),
        Some(json!({ "workspaceId": workspace })),
    )
    .await;
    assert_eq!(resp.status(), StatusCode::OK);
    assert_attachment_headers(
        resp.headers(),
        "connector-check.json",
        "connector check record export",
    );
    let digest = resp
        .headers()
        .get("x-content-sha256")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default();
    assert!(
        digest.starts_with("sha256:")
            && digest["sha256:".len()..].len() == 64
            && digest["sha256:".len()..]
                .bytes()
                .all(|b| b.is_ascii_hexdigit()),
        "connector check record export: unexpected X-Content-SHA256 `{digest}`"
    );
}
