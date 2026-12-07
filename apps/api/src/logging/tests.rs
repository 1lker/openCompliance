use std::{
    collections::HashSet,
    fs, io,
    net::TcpListener,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::{
    Extension,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use open_compliance_controls::evidence_documents::settings::DocumentLimits;
use open_compliance_core::{
    access::{self, AccessPolicy, Role},
    evidence_store::EvidenceStore,
    request_id::REQUEST_ID_HEADER,
    server_secret::EncryptionSecret,
    signin_throttle::{Settings as ThrottleSettings, SignInThrottle},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::{
    filter::LevelFilter, fmt::MakeWriter, layer::SubscriberExt, registry::Registry,
};

use super::{LogFormat, RedactingLogLayer, subscriber};
use crate::{
    AppState,
    ops_metrics::{MetricsToken, PublicMetrics},
};

const ORIGIN: &str = "http://127.0.0.1:3000";

#[derive(Clone, Default)]
struct LogSink(Arc<Mutex<Vec<u8>>>);

impl LogSink {
    fn text(&self) -> String {
        let bytes = self.0.lock().unwrap();
        String::from_utf8(bytes.clone()).unwrap()
    }
}

struct SinkWriter(Arc<Mutex<Vec<u8>>>);

impl io::Write for SinkWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogSink {
    type Writer = SinkWriter;

    fn make_writer(&'a self) -> Self::Writer {
        SinkWriter(Arc::clone(&self.0))
    }
}

/// Synthetic fixture secrets covering every sensitive category named in IAN-86:
/// provider secrets, access codes, session/API/metrics tokens, and evidence bodies.
struct SecretFixtures {
    github_pem_body: String,
    github_pem: String,
    oidc_client_secret: String,
    slack_token: String,
    github_pat: String,
    aws_access_key: String,
    jwt_token: String,
    smtp_password: String,
    webhook_secret: String,
    db_password: String,
    metrics_token: String,
    access_code: String,
    wrong_access_code: String,
    session_token: String,
    api_token: String,
    api_token_secret: String,
    evidence_body_marker: String,
    evidence_pdf_bytes: Vec<u8>,
}

impl SecretFixtures {
    fn synthetic() -> Self {
        let github_pem_body = "FIXTURE-GITHUB-PEM-KEY-BODY-IAN86-DO-NOT-LOG".to_owned();
        let github_pem =
            format!("-----BEGIN PRIVATE KEY-----\n{github_pem_body}\n-----END PRIVATE KEY-----");
        let api_token_secret =
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210".to_owned();
        let api_token = format!("oct_0123456789abcdef_{api_token_secret}");
        let evidence_body_marker =
            "CONFIDENTIAL-EVIDENCE-BODY-IAN86-9e7f3a1c-DO-NOT-LOG".to_owned();
        let evidence_pdf_bytes = format!("%PDF-1.7\n%{evidence_body_marker}\n%%EOF\n").into_bytes();

        Self {
            github_pem_body,
            github_pem,
            oidc_client_secret: "fixture-oidc-client-secret-ian86-4f9b2c1a".to_owned(),
            slack_token: "xoxb-0000000000-0000000000-fixtureSlackTokenIan86".to_owned(),
            github_pat: "ghp_fixtureGitHubPatIan860000000000".to_owned(),
            aws_access_key: "AKIAFIXTUREKEYIAN860".to_owned(),
            jwt_token: "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJmaXh0dXJlLWlhbjg2In0.fixtureSignatureIan86"
                .to_owned(),
            smtp_password: "fixture-smtp-password-ian86-7d3e".to_owned(),
            webhook_secret: "fixture-webhook-signing-secret-ian86-8c2b".to_owned(),
            db_password: "fixtureDbPasswordIan86".to_owned(),
            metrics_token: "fixture-metrics-bearer-token-ian86-5a1d".to_owned(),
            access_code: "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"
                .to_owned(),
            wrong_access_code: "ffeeddccbbaa00998877665544332211ffeeddccbbaa00998877665544332211"
                .to_owned(),
            session_token: "aa11bb22cc33dd44ee55ff6600778899aa11bb22cc33dd44ee55ff6600778899"
                .to_owned(),
            api_token,
            api_token_secret,
            evidence_body_marker,
            evidence_pdf_bytes,
        }
    }

    fn named_secrets(&self) -> Vec<(&'static str, &str)> {
        vec![
            ("github_pem_body", self.github_pem_body.as_str()),
            ("oidc_client_secret", self.oidc_client_secret.as_str()),
            ("slack_token", self.slack_token.as_str()),
            ("github_pat", self.github_pat.as_str()),
            ("aws_access_key", self.aws_access_key.as_str()),
            ("jwt_token", self.jwt_token.as_str()),
            ("smtp_password", self.smtp_password.as_str()),
            ("webhook_secret", self.webhook_secret.as_str()),
            ("db_password", self.db_password.as_str()),
            ("metrics_token", self.metrics_token.as_str()),
            ("access_code", self.access_code.as_str()),
            ("wrong_access_code", self.wrong_access_code.as_str()),
            ("session_token", self.session_token.as_str()),
            ("api_token", self.api_token.as_str()),
            ("api_token_secret", self.api_token_secret.as_str()),
            ("evidence_body", self.evidence_body_marker.as_str()),
        ]
    }
}

/// Checks captured log or metrics text for any fixture secret value or unredacted secret marker.
fn find_leaked_secrets<'a>(output: &str, secrets: &[(&'a str, &'a str)]) -> Vec<&'a str> {
    let mut leaked = Vec::new();
    for (name, value) in secrets {
        if !value.is_empty() && output.contains(value) {
            leaked.push(*name);
        }
    }
    if output.contains("-----BEGIN ") && output.contains("PRIVATE KEY-----") {
        leaked.push("pem_private_key_header");
    }
    leaked
}

fn assert_no_secrets_leaked(source: &str, output: &str, secrets: &[(&str, &str)]) {
    let leaked = find_leaked_secrets(output, secrets);
    assert!(
        leaked.is_empty(),
        "{source} leaked fixture secret(s): {leaked:?}"
    );
}

fn is_valid_uuid_v4(value: &str) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    value.len() == 36
        && parts.len() == 5
        && parts[0].len() == 8
        && parts[1].len() == 4
        && parts[2].len() == 4
        && parts[3].len() == 4
        && parts[4].len() == 12
        && parts[2].starts_with('4')
        && matches!(parts[3].as_bytes()[0], b'8' | b'9' | b'a' | b'b')
        && parts.iter().all(|part| {
            part.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
}

fn lazy_state() -> AppState {
    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let pool = PgPoolOptions::new()
        .acquire_timeout(Duration::from_millis(250))
        .connect_lazy(&format!("postgres://unused@127.0.0.1:{port}/unused"))
        .unwrap();
    AppState {
        pool,
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

#[test]
fn log_format_configuration_defaults_to_text_and_validates_values() {
    assert_eq!(
        LogFormat::configure_with(&|_| None).unwrap(),
        LogFormat::Text
    );
    assert_eq!(
        LogFormat::configure_with(&|_| Some("text".into())).unwrap(),
        LogFormat::Text
    );
    assert_eq!(
        LogFormat::configure_with(&|_| Some("json".into())).unwrap(),
        LogFormat::Json
    );
    for invalid in ["yaml", "JSON", "structured"] {
        let error = LogFormat::configure_with(&|_| Some(invalid.into())).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(
            !error.to_string().contains(invalid),
            "error should not echo raw env value"
        );
    }
}

#[test]
fn json_and_text_logs_emit_structured_fields_and_span_request_id() {
    let json_sink = LogSink::default();
    let text_sink = LogSink::default();
    let dispatch = Registry::default()
        .with(LevelFilter::INFO)
        .with(RedactingLogLayer::new(LogFormat::Json, json_sink.clone()))
        .with(RedactingLogLayer::new(LogFormat::Text, text_sink.clone()));

    let request_id = "550e8400-e29b-41d4-a716-446655440000";
    tracing::subscriber::with_default(dispatch, || {
        tracing::info!(port = 3000u64, ready = true, "Server started");
        let span = tracing::info_span!(
            "http_request",
            request_id = %request_id,
            method = "GET",
            path = "/api/health/live",
        );
        span.in_scope(|| {
            tracing::warn!(
                status = 503u16,
                detail = "line one\n\"quoted\" café",
                "Readiness degraded"
            );
        });
    });

    let json_lines: Vec<Value> = json_sink
        .text()
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("every JSON log line is valid JSON"))
        .collect();
    assert_eq!(json_lines.len(), 2);

    assert_eq!(json_lines[0]["level"], "INFO");
    assert_eq!(json_lines[0]["message"], "Server started");
    assert_eq!(json_lines[0]["port"], 3000);
    assert_eq!(json_lines[0]["ready"], true);
    assert!(json_lines[0]["timestamp"].as_str().unwrap().ends_with('Z'));
    assert!(json_lines[0]["target"].as_str().is_some());
    assert!(json_lines[0].get("request_id").is_none());

    assert_eq!(json_lines[1]["level"], "WARN");
    assert_eq!(json_lines[1]["message"], "Readiness degraded");
    assert_eq!(json_lines[1]["request_id"], request_id);
    assert_eq!(json_lines[1]["status"], 503);
    assert_eq!(json_lines[1]["detail"], "line one\n\"quoted\" café");

    let text_output = text_sink.text();
    let text_lines: Vec<&str> = text_output.lines().collect();
    assert_eq!(text_lines.len(), 2);
    assert!(text_lines[0].contains("INFO"));
    assert!(text_lines[0].contains("Server started"));
    assert!(text_lines[1].contains(&format!("[request_id={request_id}]")));
    assert!(text_lines[1].contains("Readiness degraded"));
    assert!(text_lines[1].contains("status=503"));
}

#[tokio::test]
async fn request_id_header_and_json_logs_correlate_across_success_and_error_responses() {
    let app = crate::app(lazy_state(), Path::new("unused"));
    let json_sink = LogSink::default();
    let log_subscriber = subscriber(LogFormat::Json, json_sink.clone(), LevelFilter::INFO);

    let cases = [
        (Method::GET, "/api/health/live", StatusCode::OK),
        (Method::GET, "/api/v1/status", StatusCode::UNAUTHORIZED),
        (Method::POST, "/api/session", StatusCode::FORBIDDEN),
        (Method::GET, "/api/does-not-exist", StatusCode::NOT_FOUND),
        (
            Method::GET,
            "/api/api-tokens",
            StatusCode::INTERNAL_SERVER_ERROR,
        ),
        (
            Method::GET,
            "/api/health/ready",
            StatusCode::SERVICE_UNAVAILABLE,
        ),
        (
            Method::GET,
            "/api/oidc/callback?code=SECRET-OAUTH-CODE-9999&state=SECRET-STATE-8888",
            StatusCode::NOT_FOUND,
        ),
    ];

    let mut observed: Vec<(String, u16, &'static str)> = Vec::new();
    async {
        // Register request_id::middleware callsites and refresh cached interest before recording
        // assertions so parallel tests without a subscriber cannot leave them at Interest::never().
        let _ = app
            .clone()
            .oneshot(
                Request::get("/api/health/live")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        tracing::callsite::rebuild_interest_cache();

        for (method, uri, expected_status) in cases {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(uri)
                        .header(
                            REQUEST_ID_HEADER,
                            "client-spoofed-request-id-should-be-ignored",
                        )
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), expected_status, "uri={uri}");
            let header_id = response
                .headers()
                .get(REQUEST_ID_HEADER)
                .expect("every response must carry x-request-id")
                .to_str()
                .unwrap()
                .to_owned();
            assert!(
                is_valid_uuid_v4(&header_id),
                "expected server-assigned UUIDv4, got {header_id}"
            );
            assert_ne!(header_id, "client-spoofed-request-id-should-be-ignored");
            let path_only = uri.split('?').next().unwrap();
            observed.push((header_id, expected_status.as_u16(), path_only));
        }
    }
    .with_subscriber(log_subscriber)
    .await;

    let unique_ids: HashSet<&str> = observed.iter().map(|(id, _, _)| id.as_str()).collect();
    assert_eq!(
        unique_ids.len(),
        observed.len(),
        "each request must get a unique ID"
    );

    let raw_output = json_sink.text();
    assert!(!raw_output.contains("client-spoofed-request-id-should-be-ignored"));
    assert!(!raw_output.contains("SECRET-OAUTH-CODE-9999"));
    assert!(!raw_output.contains("SECRET-STATE-8888"));

    let entries: Vec<Value> = raw_output
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("valid JSON line"))
        .collect();
    for (request_id, expected_status, expected_path) in &observed {
        let matched = entries.iter().any(|entry| {
            entry["request_id"].as_str() == Some(request_id.as_str())
                && entry["status"].as_u64() == Some(u64::from(*expected_status))
                && entry["path"].as_str() == Some(*expected_path)
                && entry["message"].as_str() == Some("HTTP request completed")
        });
        assert!(
            matched,
            "missing JSON log entry for request_id={request_id} status={expected_status} path={expected_path}"
        );
    }
}

#[test]
fn redacting_logger_scrubs_provider_secrets_codes_tokens_and_evidence_bodies() {
    let fixtures = SecretFixtures::synthetic();
    let json_sink = LogSink::default();
    let text_sink = LogSink::default();
    let dispatch = Registry::default()
        .with(LevelFilter::INFO)
        .with(RedactingLogLayer::new(LogFormat::Json, json_sink.clone()))
        .with(RedactingLogLayer::new(LogFormat::Text, text_sink.clone()));

    let benign_workspace = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let benign_digest = format!("sha256:{benign_workspace}");

    tracing::subscriber::with_default(dispatch, || {
        tracing::warn!(
            private_key = %fixtures.github_pem,
            "GitHub key failed: {}",
            fixtures.github_pem
        );
        tracing::warn!(
            client_secret = %fixtures.oidc_client_secret,
            "OIDC exchange failed client_secret={}",
            fixtures.oidc_client_secret
        );
        tracing::warn!(
            "Provider tokens {} {} {} {}",
            fixtures.slack_token,
            fixtures.github_pat,
            fixtures.aws_access_key,
            fixtures.jwt_token
        );
        tracing::warn!(
            password = %fixtures.smtp_password,
            webhook_secret = %fixtures.webhook_secret,
            "Database URL postgres://portable:{}@db:5432/portable",
            fixtures.db_password
        );
        tracing::warn!("Authorization: Bearer {}", fixtures.metrics_token);
        tracing::warn!(
            access_code = %fixtures.access_code,
            "Sign in failed for {} and {}",
            fixtures.access_code,
            fixtures.wrong_access_code
        );
        tracing::warn!(
            cookie = %format!("__Host-oc_session={}", fixtures.session_token),
            "Cookie: __Host-oc_session={}; Path=/",
            fixtures.session_token
        );
        tracing::warn!(
            "App cookies oc_loopback_session=shortLoopbackSessionVal86 __Host-oc_oidc_flow=shortOidcFlowVal86 oc_loopback_oidc_flow=shortLoopbackOidcVal86"
        );
        tracing::warn!(
            api_token = %fixtures.api_token,
            "Token rejected: {} secret={}",
            fixtures.api_token,
            fixtures.api_token_secret
        );
        tracing::warn!(
            evidence_body = %fixtures.evidence_body_marker,
            document_body = %fixtures.evidence_body_marker,
            "Document bytes stored"
        );
        // Benign operational metadata remains visible.
        tracing::info!(
            workspace = %benign_workspace,
            digest = %benign_digest,
            token = 42i64,
            "Benign operational event"
        );
    });

    let json_text = json_sink.text();
    let text_output = text_sink.text();
    let secrets = fixtures.named_secrets();

    assert_no_secrets_leaked("json logs", &json_text, &secrets);
    assert_no_secrets_leaked("text logs", &text_output, &secrets);
    for short_cookie in [
        "shortLoopbackSessionVal86",
        "shortOidcFlowVal86",
        "shortLoopbackOidcVal86",
    ] {
        assert!(
            !json_text.contains(short_cookie) && !text_output.contains(short_cookie),
            "short app cookie value leaked: {short_cookie}"
        );
    }

    let parsed: Vec<Value> = json_text
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("redacted JSON remains valid"))
        .collect();
    let benign = parsed
        .iter()
        .find(|entry| entry["message"] == "Benign operational event")
        .expect("benign event logged");
    assert_eq!(benign["workspace"], benign_workspace);
    assert_eq!(benign["digest"], benign_digest);
    assert_eq!(benign["token"], 42);
}

#[test]
fn redacting_logger_scrubs_json_quoted_secrets_in_json_and_text_logs() {
    let fixtures = SecretFixtures::synthetic();
    let opaque_access_token = "fixture-opaque-access-token-ian86-3b7e9a1c";
    let single_quoted_secret = "fixture-single-quoted-secret-ian86-6e4d2a";
    let single_quoted_token = "fixture-single-quoted-token-ian86-9c1f5b";

    let compact_json = serde_json::to_string(&json!({
        "client_secret": fixtures.oidc_client_secret,
        "access_token": opaque_access_token,
        "password": fixtures.smtp_password,
        "webhook_secret": fixtures.webhook_secret,
        "metrics_token": fixtures.metrics_token,
        "token_type": "Bearer",
        "status": "ok",
        "client_id": "open-compliance-app",
        "secret_count": 0
    }))
    .unwrap();
    let spaced_json = format!(
        "{{\"client_secret\" : \"{}\", \"password\": \"{}\"}}",
        fixtures.oidc_client_secret, fixtures.smtp_password
    );
    let single_quoted = format!(
        "{{'client_secret': '{single_quoted_secret}', 'access_token':'{single_quoted_token}'}}"
    );
    let quoted_head = "fixture-quoted-head-ian86";
    let quoted_tail = "fixture-quoted-tail-ian86-99";
    let quoted_password = format!("{quoted_head}\"{quoted_tail}");
    let backslash_quoted_head = "fixture-bsq-head-ian86";
    let backslash_quoted_tail = "fixture-bsq-tail-ian86-88";
    let backslash_quoted_secret = format!("{backslash_quoted_head}\\\"{backslash_quoted_tail}");
    let trailing_backslash_body = "fixture-trailing-slash-ian86";
    let trailing_backslash_secret = format!("{trailing_backslash_body}\\");
    let escaped_secret_json = serde_json::to_string(&json!({
        "client_secret": backslash_quoted_secret,
        "password": quoted_password,
        "webhook_secret": trailing_backslash_secret,
        "workspace_label": "escaped-secret-app"
    }))
    .unwrap();

    let json_sink = LogSink::default();
    let text_sink = LogSink::default();
    let dispatch = Registry::default()
        .with(LevelFilter::INFO)
        .with(RedactingLogLayer::new(LogFormat::Json, json_sink.clone()))
        .with(RedactingLogLayer::new(LogFormat::Text, text_sink.clone()));

    tracing::subscriber::with_default(dispatch, || {
        tracing::warn!(detail = %compact_json, "Upstream JSON payload: {compact_json}");
        tracing::warn!(detail = ?compact_json, "Debug JSON payload");
        tracing::warn!("Spaced JSON payload: {spaced_json}");
        tracing::warn!("Single-quoted payload: {single_quoted}");
        tracing::warn!(
            detail = ?escaped_secret_json,
            "Debug JSON payload with embedded quotes"
        );
    });

    let json_text = json_sink.text();
    let text_output = text_sink.text();
    let secrets = vec![
        ("oidc_client_secret", fixtures.oidc_client_secret.as_str()),
        ("opaque_access_token", opaque_access_token),
        ("smtp_password", fixtures.smtp_password.as_str()),
        ("webhook_secret", fixtures.webhook_secret.as_str()),
        ("metrics_token", fixtures.metrics_token.as_str()),
        ("single_quoted_secret", single_quoted_secret),
        ("single_quoted_token", single_quoted_token),
        ("quoted_password_head", quoted_head),
        ("quoted_password_tail", quoted_tail),
        ("backslash_quoted_head", backslash_quoted_head),
        ("backslash_quoted_tail", backslash_quoted_tail),
        ("trailing_backslash_body", trailing_backslash_body),
    ];

    assert_no_secrets_leaked("json logs", &json_text, &secrets);
    assert_no_secrets_leaked("text logs", &text_output, &secrets);

    let parsed: Vec<Value> = json_text
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("redacted JSON remains valid"))
        .collect();
    assert_eq!(parsed.len(), 5);

    let detail = parsed[0]["detail"].as_str().unwrap();
    let detail_json: Value = serde_json::from_str(detail).unwrap();
    for key in [
        "client_secret",
        "access_token",
        "password",
        "webhook_secret",
        "metrics_token",
    ] {
        assert_eq!(detail_json[key], "[REDACTED]", "key={key}");
    }
    assert_eq!(detail_json["token_type"], "Bearer");
    assert_eq!(detail_json["status"], "ok");
    assert_eq!(detail_json["client_id"], "open-compliance-app");
    assert_eq!(detail_json["secret_count"], 0);

    let debug_detail = parsed[4]["detail"].as_str().unwrap();
    let unquoted_debug: String =
        serde_json::from_str(debug_detail).expect("redacted debug JSON stays a valid string");
    let debug_json: Value =
        serde_json::from_str(&unquoted_debug).expect("redacted debug payload stays valid JSON");
    for key in ["client_secret", "password", "webhook_secret"] {
        assert_eq!(debug_json[key], "[REDACTED]", "debug key={key}");
    }
    assert_eq!(debug_json["workspace_label"], "escaped-secret-app");

    assert!(text_output.contains("[REDACTED]"));
    assert!(text_output.contains("open-compliance-app"));
    assert!(text_output.contains("escaped-secret-app"));
}

#[test]
fn redaction_detector_fails_when_any_fixture_secret_is_logged() {
    let fixtures = SecretFixtures::synthetic();
    let secrets = fixtures.named_secrets();

    for (name, secret_value) in &secrets {
        let raw_sink = LogSink::default();
        let raw_subscriber = tracing_subscriber::fmt()
            .with_writer(raw_sink.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::TRACE)
            .finish();
        tracing::subscriber::with_default(raw_subscriber, || {
            tracing::warn!("simulated accidental leak of {secret_value}");
        });
        let leaked = find_leaked_secrets(&raw_sink.text(), &secrets);
        assert!(
            leaked.contains(name),
            "detector failed to catch logged fixture secret '{name}'"
        );
    }

    // Metrics label leak must also be caught by the detector.
    let simulated_metrics = format!(
        "open_compliance_connector_failed_runs_total{{connector=\"{}\"}} 1\n",
        fixtures.oidc_client_secret
    );
    let leaked_metric = find_leaked_secrets(&simulated_metrics, &secrets);
    assert!(
        leaked_metric.contains(&"oidc_client_secret"),
        "detector failed to catch secret in metrics labels"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn end_to_end_flows_never_emit_provider_secrets_codes_tokens_or_evidence_bodies_in_logs_or_metrics()
 {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();

    let evidence_dir = tempfile::tempdir().unwrap();
    fs::set_permissions(evidence_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let evidence_store = EvidenceStore::open(evidence_dir.path().to_path_buf()).unwrap();

    let mut fixtures = SecretFixtures::synthetic();
    let workspace = format!("log-redact-{}", &access::random_token().unwrap()[..16]);

    // Real provider secret objects whose Debug/formatting must never leak.
    let encryption_secret = EncryptionSecret::from_bytes(fixtures.oidc_client_secret.as_bytes());
    let metrics_token = Arc::new(MetricsToken::from_secret(&fixtures.metrics_token).unwrap());

    // Real access codes issued in PostgreSQL.
    let operator_code =
        crate::members::codes::issue_code(&pool, &workspace, "operator", Role::Operator, None)
            .await
            .unwrap();
    let accountable_code =
        crate::members::codes::issue_code(&pool, &workspace, "accountable", Role::Operator, None)
            .await
            .unwrap();
    let reviewer_code =
        crate::members::codes::issue_code(&pool, &workspace, "reviewer", Role::Reviewer, None)
            .await
            .unwrap();
    fixtures.access_code = operator_code.clone();

    let state = AppState {
        pool: pool.clone(),
        evidence_store: Some(evidence_store),
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let throttle = SignInThrottle::new(ThrottleSettings {
        source_max_attempts: 2,
        source_window_seconds: 60,
        member_max_attempts: 2,
        member_window_seconds: 60,
        trusted_proxies: Vec::new(),
    });
    let app = crate::app(state.clone(), Path::new("unused"))
        .layer(Extension(DocumentLimits::default()))
        .layer(Extension(PublicMetrics::new(Arc::clone(&metrics_token))))
        .layer(Extension(throttle));

    let json_sink = LogSink::default();
    let text_sink = LogSink::default();
    let raw_sink = LogSink::default();
    let combined = Registry::default()
        .with(LevelFilter::INFO)
        .with(RedactingLogLayer::new(LogFormat::Json, json_sink.clone()))
        .with(RedactingLogLayer::new(LogFormat::Text, text_sink.clone()))
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(raw_sink.clone())
                .with_ansi(false),
        );

    let mut request_ids: Vec<(String, u16)> = Vec::new();
    let (metrics_text, session_token_value, reviewer_session_value, created_api_token) = async {
        // Register request_id::middleware callsites and refresh cached interest before recording
        // assertions so parallel tests without a subscriber cannot leave them at Interest::never().
        let _ = app
            .clone()
            .oneshot(
                Request::get("/api/health/live")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        tracing::callsite::rebuild_interest_cache();

        // Log Debug of secret wrapper types to verify neither leaks raw secret bytes.
        tracing::info!(?encryption_secret, ?metrics_token, "Loaded secret wrappers");

        // 1. Sign in as operator, accountable, and reviewer with real access codes.
        let sign_in_member = |code: String| {
            let app = app.clone();
            async move {
                let response = app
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
                let req_id = response.headers()[REQUEST_ID_HEADER]
                    .to_str()
                    .unwrap()
                    .to_owned();
                let cookie = response.headers()[header::SET_COOKIE]
                    .to_str()
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap()
                    .to_owned();
                (req_id, cookie)
            }
        };

        let (req_id, operator_cookie) = sign_in_member(operator_code.clone()).await;
        request_ids.push((req_id, StatusCode::NO_CONTENT.as_u16()));
        let (req_id, _accountable_cookie) = sign_in_member(accountable_code.clone()).await;
        request_ids.push((req_id, StatusCode::NO_CONTENT.as_u16()));
        let (req_id, reviewer_cookie) = sign_in_member(reviewer_code.clone()).await;
        request_ids.push((req_id, StatusCode::NO_CONTENT.as_u16()));

        let operator_token = operator_cookie
            .split_once('=')
            .map(|(_, value)| value.to_owned())
            .unwrap();
        let reviewer_token = reviewer_cookie
            .split_once('=')
            .map(|(_, value)| value.to_owned())
            .unwrap();

        // 2. Reviewer refused on operator-only endpoint (403 + x-request-id).
        let forbidden = app
            .clone()
            .oneshot(
                Request::get("/api/api-tokens")
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::COOKIE, &reviewer_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
        request_ids.push((
            forbidden.headers()[REQUEST_ID_HEADER]
                .to_str()
                .unwrap()
                .to_owned(),
            StatusCode::FORBIDDEN.as_u16(),
        ));

        // 3. Create an API token, use it, and send a bad secret part to trigger refusal logs.
        let listed = app
            .clone()
            .oneshot(
                Request::get("/api/api-tokens")
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::COOKIE, &operator_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(listed.status(), StatusCode::OK);
        let listed_json: Value =
            serde_json::from_slice(&to_bytes(listed.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        let expires_on = listed_json["expiry"]["defaultExpiresOn"].clone();

        let created = app
            .clone()
            .oneshot(
                Request::post("/api/api-tokens")
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::COOKIE, &operator_cookie)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        json!({
                            "requestId": "redact-create-token",
                            "name": "Redaction check",
                            "scopes": ["read_status"],
                            "expiresOn": expires_on,
                        })
                        .to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(created.status(), StatusCode::OK);
        let created_json: Value =
            serde_json::from_slice(&to_bytes(created.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        let api_token_value = created_json["value"].as_str().unwrap().to_owned();
        let public_part = api_token_value
            .strip_prefix("oct_")
            .unwrap()
            .split('_')
            .next()
            .unwrap();
        let bad_api_token = format!("oct_{public_part}_{}", fixtures.api_token_secret);

        let token_ok = app
            .clone()
            .oneshot(
                Request::get("/api/v1/status")
                    .header(header::AUTHORIZATION, format!("Bearer {api_token_value}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(token_ok.status(), StatusCode::OK);

        let token_bad = app
            .clone()
            .oneshot(
                Request::get("/api/v1/status")
                    .header(header::AUTHORIZATION, format!("Bearer {bad_api_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(token_bad.status(), StatusCode::UNAUTHORIZED);

        // 4. Upload and download an evidence document containing confidential fixture body text.
        let doc_sha = digest(&fixtures.evidence_pdf_bytes);
        let upload_uri = format!(
            "/api/documents?workspaceId={workspace}&memberId=operator&requestId=redact-doc-1\
             &title=Confidential%20Evidence&classification=confidential&ownerMemberId=accountable\
             &fileName=confidential.pdf&sha256={doc_sha}"
        );
        let uploaded = app
            .clone()
            .oneshot(
                Request::post(&upload_uri)
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::COOKIE, &operator_cookie)
                    .header(header::CONTENT_TYPE, "application/pdf")
                    .body(Body::from(fixtures.evidence_pdf_bytes.clone()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(uploaded.status(), StatusCode::CREATED);
        let uploaded_json: Value =
            serde_json::from_slice(&to_bytes(uploaded.into_body(), 64 * 1024).await.unwrap())
                .unwrap();
        let doc_id = uploaded_json["document"]["id"].as_str().unwrap().to_owned();

        let downloaded = app
            .clone()
            .oneshot(
                Request::get(format!("/api/documents/{doc_id}/versions/1/download"))
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::COOKIE, &operator_cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(downloaded.status(), StatusCode::OK);
        let downloaded_bytes = to_bytes(downloaded.into_body(), 64 * 1024).await.unwrap();
        assert_eq!(
            downloaded_bytes.as_ref(),
            fixtures.evidence_pdf_bytes.as_slice()
        );

        // 5. Trigger sign-in failures into 429 Too Many Requests with a wrong access code.
        for expected in [
            StatusCode::UNAUTHORIZED,
            StatusCode::UNAUTHORIZED,
            StatusCode::TOO_MANY_REQUESTS,
        ] {
            let attempt = app
                .clone()
                .oneshot(
                    Request::post("/api/session")
                        .header(header::ORIGIN, ORIGIN)
                        .header(header::CONTENT_TYPE, "application/json")
                        .body(Body::from(
                            json!({ "code": fixtures.wrong_access_code }).to_string(),
                        ))
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(attempt.status(), expected);
            request_ids.push((
                attempt.headers()[REQUEST_ID_HEADER]
                    .to_str()
                    .unwrap()
                    .to_owned(),
                expected.as_u16(),
            ));
        }

        // 6. Scrape opt-in metrics endpoint (unauthorized rejected, authorized returns Prometheus text).
        let unauth_metrics = app
            .clone()
            .oneshot(Request::get("/api/metrics").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(unauth_metrics.status(), StatusCode::UNAUTHORIZED);

        let auth_metrics = app
            .clone()
            .oneshot(
                Request::get("/api/metrics")
                    .header(
                        header::AUTHORIZATION,
                        format!("Bearer {}", fixtures.metrics_token),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth_metrics.status(), StatusCode::OK);
        request_ids.push((
            auth_metrics.headers()[REQUEST_ID_HEADER]
                .to_str()
                .unwrap()
                .to_owned(),
            StatusCode::OK.as_u16(),
        ));
        let metrics_bytes = to_bytes(auth_metrics.into_body(), 256 * 1024)
            .await
            .unwrap();
        let metrics_text = String::from_utf8(metrics_bytes.to_vec()).unwrap();

        (
            metrics_text,
            operator_token,
            reviewer_token,
            api_token_value,
        )
    }
    .with_subscriber(combined)
    .await;

    let api_token_secret_part = created_api_token.rsplit_once('_').unwrap().1.to_owned();
    let mut secrets: Vec<(&str, &str)> = fixtures.named_secrets();
    secrets.push(("accountable_code", accountable_code.as_str()));
    secrets.push(("reviewer_code", reviewer_code.as_str()));
    secrets.push(("live_operator_session", session_token_value.as_str()));
    secrets.push(("live_reviewer_session", reviewer_session_value.as_str()));
    secrets.push(("live_api_token", created_api_token.as_str()));
    secrets.push(("live_api_token_secret", api_token_secret_part.as_str()));

    let json_text = json_sink.text();
    let text_output = text_sink.text();
    let raw_output = raw_sink.text();

    assert_no_secrets_leaked("json logs", &json_text, &secrets);
    assert_no_secrets_leaked("text logs", &text_output, &secrets);
    assert_no_secrets_leaked("raw tracing events", &raw_output, &secrets);
    assert_no_secrets_leaked("prometheus metrics", &metrics_text, &secrets);
    assert!(
        !metrics_text.contains(&workspace),
        "metrics labels must never contain workspace identifiers"
    );
    assert!(
        metrics_text.contains("open_compliance_evidence_store_objects 1"),
        "expected uploaded evidence object in metrics: {metrics_text}"
    );

    // Direct collect+render snapshot must also stay free of fixture secrets and workspace IDs.
    let direct_snapshot = open_compliance_views::ops_metrics::collect(&state)
        .await
        .unwrap();
    let direct_metrics = open_compliance_views::ops_metrics::render(&direct_snapshot);
    assert_no_secrets_leaked("direct metrics snapshot", &direct_metrics, &secrets);
    assert!(!direct_metrics.contains(&workspace));

    // Every JSON log line must parse cleanly and match observed x-request-id headers (including 429).
    let parsed_json: Vec<Value> = json_text
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).expect("valid JSON line"))
        .collect();
    for (req_id, expected_status) in &request_ids {
        assert!(
            parsed_json.iter().any(|entry| {
                entry["request_id"].as_str() == Some(req_id.as_str())
                    && entry["status"].as_u64() == Some(u64::from(*expected_status))
            }),
            "missing correlated JSON log for request_id={req_id} status={expected_status}"
        );
    }
}
