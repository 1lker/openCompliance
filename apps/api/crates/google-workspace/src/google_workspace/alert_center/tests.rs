use std::{
    collections::HashMap,
    process::Command,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    Form, Json, Router,
    extract::Query,
    http::{HeaderMap, StatusCode, header},
    response::IntoResponse,
    routing::{get, post},
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::Deserialize;
use serde_json::json;
use tokio::net::TcpListener;
use url::Url;

use super::*;

struct TestRsaKeyPair {
    private_pem: String,
    public_pem: String,
}

fn test_rsa_keypair() -> &'static TestRsaKeyPair {
    static PAIR: OnceLock<TestRsaKeyPair> = OnceLock::new();
    PAIR.get_or_init(|| {
        let priv_out = Command::new("openssl")
            .args([
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                "rsa_keygen_bits:2048",
            ])
            .output()
            .expect("openssl genpkey must be available");
        assert!(priv_out.status.success(), "openssl genpkey failed");
        let mut child = Command::new("openssl")
            .args(["pkey", "-pubout"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("openssl pkey -pubout must spawn");
        use std::io::Write;
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(&priv_out.stdout).unwrap();
        drop(stdin);
        let pub_out = child.wait_with_output().unwrap();
        assert!(pub_out.status.success(), "openssl pkey -pubout failed");
        TestRsaKeyPair {
            private_pem: String::from_utf8(priv_out.stdout).unwrap(),
            public_pem: String::from_utf8(pub_out.stdout).unwrap(),
        }
    })
}

fn service_account_json(token_uri: Option<&str>) -> String {
    let pair = test_rsa_keypair();
    let mut obj = json!({
        "type": "service_account",
        "client_email": "alert-reader@northwind-sec.iam.gserviceaccount.com",
        "private_key": pair.private_pem,
    });
    if let Some(uri) = token_uri {
        obj["token_uri"] = json!(uri);
    }
    obj.to_string()
}

#[derive(Deserialize)]
struct DecodedAssertionClaims {
    iss: String,
    sub: String,
    scope: String,
    aud: String,
    iat: i64,
    exp: i64,
}

#[test]
fn production_client_uses_5s_backoff_and_omits_page_size() {
    let client = AlertCenterClient::new().unwrap();
    assert_eq!(client.backoff_unit(), Duration::from_secs(5));
    assert_eq!(client.page_size(), None);
}

#[test]
fn service_account_key_validates_format_blocks_ssrf_token_uri_and_redacts_debug() {
    let key = ServiceAccountKey::from_json(&service_account_json(None)).unwrap();
    assert_eq!(
        key.client_email(),
        "alert-reader@northwind-sec.iam.gserviceaccount.com"
    );
    let debug_text = format!("{key:?}");
    assert!(debug_text.contains("alert-reader@northwind-sec.iam.gserviceaccount.com"));
    assert!(!debug_text.contains("BEGIN PRIVATE KEY"));

    // Accepts Google's documented token URIs.
    assert!(ServiceAccountKey::from_json(&service_account_json(Some(TOKEN_URI))).is_ok());
    assert!(
        ServiceAccountKey::from_json(&service_account_json(Some(
            "https://accounts.google.com/o/oauth2/token"
        )))
        .is_ok()
    );

    // Rejects arbitrary token_uri (SSRF protection).
    assert_eq!(
        ServiceAccountKey::from_json(&service_account_json(Some("https://evil.example/token")))
            .unwrap_err(),
        AlertCenterError::Configuration
    );

    // Rejects wrong credential type, invalid email, and invalid private key.
    let pair = test_rsa_keypair();
    let wrong_type = json!({
        "type": "authorized_user",
        "client_email": "alert-reader@northwind-sec.iam.gserviceaccount.com",
        "private_key": pair.private_pem,
    })
    .to_string();
    assert_eq!(
        ServiceAccountKey::from_json(&wrong_type).unwrap_err(),
        AlertCenterError::Configuration
    );

    let bad_email = json!({
        "type": "service_account",
        "client_email": "not-an-email",
        "private_key": pair.private_pem,
    })
    .to_string();
    assert_eq!(
        ServiceAccountKey::from_json(&bad_email).unwrap_err(),
        AlertCenterError::Configuration
    );

    let bad_key = json!({
        "type": "service_account",
        "client_email": "alert-reader@northwind-sec.iam.gserviceaccount.com",
        "private_key": "not-a-pem-key",
    })
    .to_string();
    assert_eq!(
        ServiceAccountKey::from_json(&bad_key).unwrap_err(),
        AlertCenterError::Configuration
    );

    // AccessToken redacts Debug.
    let token = AccessToken::new("ya29.secret-alert-token".to_owned()).unwrap();
    assert!(!format!("{token:?}").contains("secret-alert-token"));
}

#[test]
fn valid_email_accepts_well_formed_and_rejects_malformed() {
    assert!(valid_email("admin@example.com"));
    assert!(valid_email("alert-sa@proj.iam.gserviceaccount.com"));
    assert!(!valid_email(""));
    assert!(!valid_email(" admin@example.com"));
    assert!(!valid_email("admin@localhost"));
    assert!(!valid_email("admin@.example.com"));
    assert!(!valid_email("admin@example.com."));
    assert!(!valid_email("admin@a..example.com"));
    assert!(!valid_email("a@b@example.com"));
    assert!(!valid_email("admin@example.com\n"));
}

#[tokio::test]
async fn dwd_jwt_assertion_paginates_alerts_and_verifies_exact_scope() {
    let seen_assertions: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_queries: Arc<Mutex<Vec<HashMap<String, String>>>> = Arc::new(Mutex::new(Vec::new()));
    let assertions_for_token = Arc::clone(&seen_assertions);
    let queries_for_alerts = Arc::clone(&seen_queries);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let token_url_str = format!("{base}/token");
    let expected_aud = token_url_str.clone();

    let app = Router::new()
        .route(
            "/token",
            post(move |Form(form): Form<HashMap<String, String>>| {
                let assertions = Arc::clone(&assertions_for_token);
                async move {
                    assert_eq!(
                        form.get("grant_type").map(String::as_str),
                        Some("urn:ietf:params:oauth:grant-type:jwt-bearer")
                    );
                    let jwt = form.get("assertion").cloned().unwrap();
                    assertions.lock().unwrap().push(jwt);
                    Json(json!({
                        "access_token": "ya29.alert-center-fixture-token",
                        "token_type": "Bearer",
                        "expires_in": 3600
                    }))
                }
            }),
        )
        .route(
            "/v1beta1/alerts",
            get(
                move |headers: HeaderMap, Query(params): Query<HashMap<String, String>>| {
                    let queries = Arc::clone(&queries_for_alerts);
                    async move {
                        assert_eq!(
                            headers
                                .get(header::AUTHORIZATION)
                                .and_then(|v| v.to_str().ok()),
                            Some("Bearer ya29.alert-center-fixture-token")
                        );
                        queries.lock().unwrap().push(params.clone());
                        match params.get("pageToken").map(String::as_str) {
                            None => Json(json!({
                                "alerts": [{
                                    "customerId": "01abc",
                                    "alertId": "alert-1",
                                    "createTime": "2026-12-09T08:00:00Z",
                                    "updateTime": "2026-12-09T08:30:00Z",
                                    "source": "Gmail phishing",
                                    "type": "User reported phishing",
                                    "deleted": false,
                                    "metadata": {
                                        "status": "CLOSED",
                                        "severity": "HIGH",
                                        "assignee": "soc@northwind.example",
                                        "updateTime": "2026-12-09T08:30:00Z"
                                    }
                                }],
                                "nextPageToken": "page-2"
                            })),
                            // Empty page that still carries a nextPageToken must keep paging.
                            Some("page-2") => Json(json!({
                                "alerts": [],
                                "nextPageToken": "page-3"
                            })),
                            Some("page-3") => Json(json!({
                                "alerts": [{
                                    "customerId": "01abc",
                                    "alertId": "alert-2",
                                    "createTime": "2026-12-09T09:00:00Z",
                                    "source": "Google Operations",
                                    "type": "Suspicious login",
                                    "metadata": {
                                        "status": "IN_PROGRESS",
                                        "severity": "MEDIUM",
                                        "assignee": "analyst@northwind.example"
                                    }
                                }]
                            })),
                            other => panic!("unexpected pageToken {other:?}"),
                        }
                    }
                },
            ),
        );
    tokio::spawn(axum::serve(listener, app).into_future());

    let key = ServiceAccountKey::from_json(&service_account_json(None)).unwrap();
    let client = AlertCenterClient::with_endpoints(
        Url::parse(&format!("{base}/")).unwrap(),
        Url::parse(&token_url_str).unwrap(),
    )
    .unwrap()
    .with_backoff_unit(Duration::from_millis(1))
    .with_page_size(Some(1));

    let alerts = client
        .list_alerts("C01abc", &key, "alerts-admin@northwind.example")
        .await
        .unwrap();
    assert_eq!(alerts.len(), 2);
    assert_eq!(alerts[0].alert_id, "alert-1");
    assert_eq!(alerts[1].alert_id, "alert-2");

    // Verify RS256 JWT assertion signature and claims strictly scoped to apps.alerts.
    let assertions = seen_assertions.lock().unwrap();
    assert_eq!(assertions.len(), 1);
    let jwt = &assertions[0];
    let header = decode_header(jwt).unwrap();
    assert_eq!(header.alg, Algorithm::RS256);
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_audience(&[expected_aud.as_str()]);
    let decoded = decode::<DecodedAssertionClaims>(
        jwt,
        &DecodingKey::from_rsa_pem(test_rsa_keypair().public_pem.as_bytes()).unwrap(),
        &validation,
    )
    .unwrap();
    assert_eq!(
        decoded.claims.iss,
        "alert-reader@northwind-sec.iam.gserviceaccount.com"
    );
    assert_eq!(decoded.claims.sub, "alerts-admin@northwind.example");
    assert_eq!(decoded.claims.scope, ALERT_CENTER_SCOPE);
    assert_eq!(decoded.claims.aud, expected_aud);
    assert_eq!(
        decoded.claims.exp - decoded.claims.iat,
        ASSERTION_LIFETIME_SECONDS
    );

    // Verify pagination query parameters: Alert Center expects leading 'C' stripped.
    let queries = seen_queries.lock().unwrap();
    assert_eq!(queries.len(), 3);
    assert_eq!(
        queries[0].get("customerId").map(String::as_str),
        Some("01abc")
    );
    assert_eq!(queries[0].get("pageSize").map(String::as_str), Some("1"));
    assert!(!queries[0].contains_key("pageToken"));
    assert_eq!(
        queries[1].get("pageToken").map(String::as_str),
        Some("page-2")
    );
    assert_eq!(
        queries[2].get("pageToken").map(String::as_str),
        Some("page-3")
    );
}

#[tokio::test]
async fn retries_http_503_with_exponential_backoff_and_fails_beyond_budget() {
    // 1. Two 503 responses followed by 200 succeeds.
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_handler = Arc::clone(&attempts);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route(
            "/token",
            post(async || {
                Json(json!({
                    "access_token": "ya29.retry-test",
                    "token_type": "Bearer"
                }))
            }),
        )
        .route(
            "/v1beta1/alerts",
            get(move || {
                let attempts = Arc::clone(&attempts_handler);
                async move {
                    let n = attempts.fetch_add(1, Ordering::SeqCst);
                    if n < 2 {
                        (
                            StatusCode::SERVICE_UNAVAILABLE,
                            Json(json!({ "error": { "code": 503, "message": "Quota exceeded" } })),
                        )
                            .into_response()
                    } else {
                        Json(json!({ "alerts": [] })).into_response()
                    }
                }
            }),
        );
    tokio::spawn(axum::serve(listener, app).into_future());

    let key = ServiceAccountKey::from_json(&service_account_json(None)).unwrap();
    let client = AlertCenterClient::with_endpoints(
        Url::parse(&format!("{base}/")).unwrap(),
        Url::parse(&format!("{base}/token")).unwrap(),
    )
    .unwrap()
    .with_backoff_unit(Duration::from_millis(1));
    let alerts = client
        .list_alerts("C01abc", &key, "admin@northwind.example")
        .await
        .unwrap();
    assert!(alerts.is_empty());
    assert_eq!(attempts.load(Ordering::SeqCst), 3);

    // 2. Persistent 503 beyond retry budget returns RateLimited.
    let persistent_attempts = Arc::new(AtomicUsize::new(0));
    let persistent_handler = Arc::clone(&persistent_attempts);
    let listener2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base2 = format!("http://{}", listener2.local_addr().unwrap());
    let app2 = Router::new()
        .route(
            "/token",
            post(async || {
                Json(json!({
                    "access_token": "ya29.retry-exhausted",
                    "token_type": "Bearer"
                }))
            }),
        )
        .route(
            "/v1beta1/alerts",
            get(move || {
                let counter = Arc::clone(&persistent_handler);
                async move {
                    counter.fetch_add(1, Ordering::SeqCst);
                    (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(json!({ "error": { "code": 503, "message": "Quota exceeded" } })),
                    )
                }
            }),
        );
    tokio::spawn(axum::serve(listener2, app2).into_future());

    let client2 = AlertCenterClient::with_endpoints(
        Url::parse(&format!("{base2}/")).unwrap(),
        Url::parse(&format!("{base2}/token")).unwrap(),
    )
    .unwrap()
    .with_backoff_unit(Duration::from_millis(1));
    let err = client2
        .list_alerts("C01abc", &key, "admin@northwind.example")
        .await
        .unwrap_err();
    assert_eq!(err, AlertCenterError::RateLimited);
    assert_eq!(
        persistent_attempts.load(Ordering::SeqCst),
        usize::try_from(BACKOFF_DOUBLINGS + 2).unwrap()
    );
}

#[tokio::test]
async fn classifies_dwd_scope_denied_api_disabled_cross_customer_and_truncated_pagination() {
    let key = ServiceAccountKey::from_json(&service_account_json(None)).unwrap();

    // 1. DWD not granted: token endpoint answers unauthorized_client -> ScopeDenied.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().route(
        "/token",
        post(async || {
            (
                StatusCode::UNAUTHORIZED,
                Json(json!({
                    "error": "unauthorized_client",
                    "error_description": "Client is unauthorized to retrieve access tokens using this method"
                })),
            )
        }),
    );
    tokio::spawn(axum::serve(listener, app).into_future());
    let client = AlertCenterClient::with_endpoints(
        Url::parse(&format!("{base}/")).unwrap(),
        Url::parse(&format!("{base}/token")).unwrap(),
    )
    .unwrap()
    .with_backoff_unit(Duration::from_millis(1));
    assert_eq!(
        client
            .list_alerts("C01abc", &key, "admin@northwind.example")
            .await
            .unwrap_err(),
        AlertCenterError::ScopeDenied
    );

    // 2. HTTP 403 API disabled / permission denied -> ScopeDenied.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route(
            "/token",
            post(async || Json(json!({ "access_token": "ya29.valid", "token_type": "Bearer" }))),
        )
        .route(
            "/v1beta1/alerts",
            get(async || {
                (
                    StatusCode::FORBIDDEN,
                    Json(json!({
                        "error": {
                            "code": 403,
                            "status": "PERMISSION_DENIED",
                            "details": [{ "reason": "SERVICE_DISABLED" }]
                        }
                    })),
                )
            }),
        );
    tokio::spawn(axum::serve(listener, app).into_future());
    let client = AlertCenterClient::with_endpoints(
        Url::parse(&format!("{base}/")).unwrap(),
        Url::parse(&format!("{base}/token")).unwrap(),
    )
    .unwrap()
    .with_backoff_unit(Duration::from_millis(1));
    assert_eq!(
        client
            .list_alerts("C01abc", &key, "admin@northwind.example")
            .await
            .unwrap_err(),
        AlertCenterError::ScopeDenied
    );

    // 3. Cross-customer response mismatch -> InvalidResponse.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route(
            "/token",
            post(async || Json(json!({ "access_token": "ya29.valid", "token_type": "Bearer" }))),
        )
        .route(
            "/v1beta1/alerts",
            get(async || {
                Json(json!({
                    "alerts": [{
                        "customerId": "99other",
                        "alertId": "alert-foreign",
                        "createTime": "2026-12-09T08:00:00Z",
                        "metadata": { "status": "CLOSED", "severity": "HIGH" }
                    }]
                }))
            }),
        );
    tokio::spawn(axum::serve(listener, app).into_future());
    let client = AlertCenterClient::with_endpoints(
        Url::parse(&format!("{base}/")).unwrap(),
        Url::parse(&format!("{base}/token")).unwrap(),
    )
    .unwrap()
    .with_backoff_unit(Duration::from_millis(1));
    assert_eq!(
        client
            .list_alerts("C01abc", &key, "admin@northwind.example")
            .await
            .unwrap_err(),
        AlertCenterError::InvalidResponse
    );

    // 4. Truncated / cyclic nextPageToken -> PaginationGap.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route(
            "/token",
            post(async || Json(json!({ "access_token": "ya29.valid", "token_type": "Bearer" }))),
        )
        .route(
            "/v1beta1/alerts",
            get(async |Query(params): Query<HashMap<String, String>>| {
                match params.get("pageToken").map(String::as_str) {
                    None => Json(json!({
                        "alerts": [{
                            "customerId": "01abc",
                            "alertId": "alert-p1",
                            "createTime": "2026-12-09T08:00:00Z",
                            "metadata": { "status": "CLOSED", "severity": "HIGH" }
                        }],
                        "nextPageToken": "loop-token"
                    })),
                    Some("loop-token") => Json(json!({
                        "alerts": [],
                        "nextPageToken": "loop-token"
                    })),
                    other => panic!("unexpected pageToken {other:?}"),
                }
            }),
        );
    tokio::spawn(axum::serve(listener, app).into_future());
    let client = AlertCenterClient::with_endpoints(
        Url::parse(&format!("{base}/")).unwrap(),
        Url::parse(&format!("{base}/token")).unwrap(),
    )
    .unwrap()
    .with_backoff_unit(Duration::from_millis(1));
    assert_eq!(
        client
            .list_alerts("C01abc", &key, "admin@northwind.example")
            .await
            .unwrap_err(),
        AlertCenterError::PaginationGap
    );

    // 5. Page 2 server failure after page 1 succeeded -> PaginationGap.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new()
        .route(
            "/token",
            post(async || Json(json!({ "access_token": "ya29.valid", "token_type": "Bearer" }))),
        )
        .route(
            "/v1beta1/alerts",
            get(async |Query(params): Query<HashMap<String, String>>| {
                match params.get("pageToken").map(String::as_str) {
                    None => Json(json!({
                        "alerts": [{
                            "customerId": "01abc",
                            "alertId": "alert-p1",
                            "createTime": "2026-12-09T08:00:00Z",
                            "metadata": { "status": "CLOSED", "severity": "HIGH" }
                        }],
                        "nextPageToken": "page-2"
                    }))
                    .into_response(),
                    Some("page-2") => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                    other => panic!("unexpected pageToken {other:?}"),
                }
            }),
        );
    tokio::spawn(axum::serve(listener, app).into_future());
    let client = AlertCenterClient::with_endpoints(
        Url::parse(&format!("{base}/")).unwrap(),
        Url::parse(&format!("{base}/token")).unwrap(),
    )
    .unwrap()
    .with_backoff_unit(Duration::from_millis(1));
    assert_eq!(
        client
            .list_alerts("C01abc", &key, "admin@northwind.example")
            .await
            .unwrap_err(),
        AlertCenterError::PaginationGap
    );
}

#[tokio::test]
async fn customer_id_strips_single_leading_c_and_rejects_missing_empty_or_unstripped_alert_ids() {
    assert_eq!(alert_center_customer_id("C046psxkn"), Some("046psxkn"));
    assert_eq!(alert_center_customer_id("046psxkn"), Some("046psxkn"));
    assert_eq!(alert_center_customer_id("CC01abc"), Some("C01abc"));
    assert_eq!(alert_center_customer_id("C"), None);
    assert_eq!(alert_center_customer_id(""), None);
    assert_eq!(alert_center_customer_id("my_customer"), None);
    assert_eq!(alert_center_customer_id("Cmy_customer"), None);

    let key = ServiceAccountKey::from_json(&service_account_json(None)).unwrap();

    // Bare "C" fails closed as Configuration before contacting the token endpoint.
    let token_hits = Arc::new(AtomicUsize::new(0));
    let token_hits_handler = Arc::clone(&token_hits);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let app = Router::new().route(
        "/token",
        post(move || {
            let counter = Arc::clone(&token_hits_handler);
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Json(json!({ "access_token": "ya29.unused", "token_type": "Bearer" }))
            }
        }),
    );
    tokio::spawn(axum::serve(listener, app).into_future());
    let client = AlertCenterClient::with_endpoints(
        Url::parse(&format!("{base}/")).unwrap(),
        Url::parse(&format!("{base}/token")).unwrap(),
    )
    .unwrap()
    .with_backoff_unit(Duration::from_millis(1));
    assert_eq!(
        client
            .list_alerts("C", &key, "admin@northwind.example")
            .await
            .unwrap_err(),
        AlertCenterError::Configuration
    );
    assert_eq!(token_hits.load(Ordering::SeqCst), 0);

    // Alerts with missing, empty, or unstripped C-prefixed customerId must all fail closed.
    for (label, alert_payload) in [
        (
            "missing customerId",
            json!({
                "alertId": "alert-missing-cid",
                "createTime": "2026-12-09T08:00:00Z",
                "metadata": { "status": "CLOSED", "severity": "HIGH" }
            }),
        ),
        (
            "empty customerId",
            json!({
                "customerId": "",
                "alertId": "alert-empty-cid",
                "createTime": "2026-12-09T08:00:00Z",
                "metadata": { "status": "CLOSED", "severity": "HIGH" }
            }),
        ),
        (
            "unstripped C-prefixed customerId",
            json!({
                "customerId": "C046psxkn",
                "alertId": "alert-prefixed-cid",
                "createTime": "2026-12-09T08:00:00Z",
                "metadata": { "status": "CLOSED", "severity": "HIGH" }
            }),
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new()
            .route(
                "/token",
                post(async || {
                    Json(json!({ "access_token": "ya29.valid", "token_type": "Bearer" }))
                }),
            )
            .route(
                "/v1beta1/alerts",
                get(move |Query(params): Query<HashMap<String, String>>| {
                    let payload = alert_payload.clone();
                    async move {
                        assert_eq!(
                            params.get("customerId").map(String::as_str),
                            Some("046psxkn"),
                            "{label}"
                        );
                        Json(json!({ "alerts": [payload] }))
                    }
                }),
            );
        tokio::spawn(axum::serve(listener, app).into_future());
        let client = AlertCenterClient::with_endpoints(
            Url::parse(&format!("{base}/")).unwrap(),
            Url::parse(&format!("{base}/token")).unwrap(),
        )
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
        assert_eq!(
            client
                .list_alerts("C046psxkn", &key, "admin@northwind.example")
                .await
                .unwrap_err(),
            AlertCenterError::InvalidResponse,
            "{label}"
        );
    }
}

#[tokio::test]
async fn drop_wipe_guards_cover_jwt_assertions_token_responses_and_rejected_tokens() {
    assert!(std::mem::needs_drop::<WipedString>());
    assert!(std::mem::needs_drop::<WipedBytes>());
    assert!(std::mem::needs_drop::<TokenSuccess>());

    let mut raw = b"secret-token-bytes".to_vec();
    wipe_bytes(&mut raw);
    assert!(raw.iter().all(|byte| *byte == 0));

    // The wiped string keeps its buffer, so the bytes it held can be read back: all of them,
    // spare capacity included, must be zero.
    let mut secret = String::from("ya29.secret-access-token");
    secret.reserve(16);
    let capacity = secret.capacity();
    wipe_string(&mut secret);
    assert!(secret.is_empty());
    assert_eq!(secret.capacity(), capacity);
    let mut buffer = std::mem::take(&mut secret).into_bytes();
    // SAFETY: `zeroize` wrote zeroes over the whole capacity of this same allocation, so every
    // byte up to `capacity` is initialized.
    unsafe { buffer.set_len(capacity) };
    assert!(buffer.iter().all(|byte| *byte == 0));

    assert_eq!(
        AccessToken::new(String::new()).unwrap_err(),
        AlertCenterError::Authentication
    );
    assert_eq!(
        AccessToken::new("ya29.bad token\n".to_owned()).unwrap_err(),
        AlertCenterError::Authentication
    );

    let key = ServiceAccountKey::from_json(&service_account_json(None)).unwrap();
    for (label, response_body) in [
        (
            "unexpected token_type",
            json!({ "access_token": "ya29.secret-mac-token", "token_type": "MAC" }),
        ),
        (
            "invalid token bytes",
            json!({ "access_token": "ya29.bad\nsecret", "token_type": "Bearer" }),
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().route(
            "/token",
            post(move || {
                let body = response_body.clone();
                async move { Json(body) }
            }),
        );
        tokio::spawn(axum::serve(listener, app).into_future());
        let client = AlertCenterClient::with_endpoints(
            Url::parse(&format!("{base}/")).unwrap(),
            Url::parse(&format!("{base}/token")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            client
                .mint_token(&key, "admin@northwind.example")
                .await
                .unwrap_err(),
            AlertCenterError::Authentication,
            "{label}"
        );
    }
}
