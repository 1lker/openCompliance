use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener as StdTcpListener,
    process::Command,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use axum::{
    extract::State,
    handler::Handler,
    http::{StatusCode as AxumStatusCode, header as axum_header},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Utc};
use open_compliance_google_workspace::BACKOFF_DOUBLINGS;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    task::JoinHandle,
    time::Instant,
};

use super::{
    Fetch, GRAPH, Graph, PREFER_INCLUDE_UNKNOWN_ENUM_MEMBERS, RefusalPolicy, SourceError,
    auth::{
        self, ASSERTION_TYPE, AuthError, Credentials, GRAPH_SCOPE, client_assertion, thumbprint,
        token_endpoint, token_error_status, token_for_scope_at, token_status,
    },
    classify_response, classify_response_with,
    client::needs_unknown_enum_members_header,
    decode_response, http_client, list_all, list_all_until, list_all_with_lease,
    retry_after_saturating,
};
use crate::connector_contract::CoverageReason;

const TEST_TENANT: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
const TEST_CLIENT_ID: &str = "4c8e2f17-9a3b-4d61-8e05-b7f2a1c9d340";

struct StaticFetch(HashMap<String, Result<Value, SourceError>>);

impl Fetch for StaticFetch {
    async fn get(&self, url: String) -> Result<Value, SourceError> {
        self.0
            .get(&url)
            .cloned()
            .unwrap_or(Err(SourceError::NotFound))
    }
}

fn classify(status: StatusCode) -> SourceError {
    classify_response(status, None)
}

#[derive(Clone)]
struct Scripted {
    status: AxumStatusCode,
    retry_after: Option<String>,
    body: Option<Value>,
}

impl Scripted {
    fn ok(body: Value) -> Self {
        Self {
            status: AxumStatusCode::OK,
            retry_after: None,
            body: Some(body),
        }
    }

    fn no_content() -> Self {
        Self {
            status: AxumStatusCode::NO_CONTENT,
            retry_after: None,
            body: None,
        }
    }

    fn too_many_requests(retry_after: Option<&str>) -> Self {
        Self {
            status: AxumStatusCode::TOO_MANY_REQUESTS,
            retry_after: retry_after.map(str::to_owned),
            body: Some(json!({ "error": { "code": "TooManyRequests" } })),
        }
    }
}

#[derive(Clone)]
struct ServerState {
    responses: Arc<Vec<Scripted>>,
    hits: Arc<AtomicUsize>,
}

async fn serve_scripted(State(state): State<ServerState>) -> Response {
    let idx = state.hits.fetch_add(1, Ordering::SeqCst);
    let item = state
        .responses
        .get(idx)
        .or_else(|| state.responses.last())
        .cloned()
        .unwrap();
    let mut resp = match item.body {
        Some(body) => (item.status, axum::Json(body)).into_response(),
        None => item.status.into_response(),
    };
    if let Some(ra) = item.retry_after {
        resp.headers_mut()
            .insert(axum_header::RETRY_AFTER, ra.parse().unwrap());
    }
    resp
}

async fn spawn_scripted(responses: Vec<Scripted>) -> (String, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let state = ServerState {
        responses: Arc::new(responses),
        hits: hits.clone(),
    };
    let app = serve_scripted.with_state(state);
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service()).await;
    });
    (origin, hits, task)
}

fn read_http_headers(stream: &mut std::net::TcpStream) {
    let mut reader = BufReader::new(stream);
    loop {
        let mut line = String::new();
        let n = reader.read_line(&mut line).unwrap_or(0);
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
    }
}

fn spawn_raw_http_once(reply: impl Into<Vec<u8>>) -> (String, std::thread::JoinHandle<()>) {
    let bytes = reply.into();
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        read_http_headers(&mut stream);
        let _ = stream.write_all(&bytes);
        let _ = stream.flush();
    });
    (format!("http://{addr}"), handle)
}

async fn tcp_listener(reply: Option<String>) -> (u16, Arc<AtomicUsize>, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let count = Arc::new(AtomicUsize::new(0));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (count_task, seen_task) = (count.clone(), seen.clone());
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            count_task.fetch_add(1, Ordering::SeqCst);
            let mut buffer = vec![0u8; 4096];
            let read = socket.read(&mut buffer).await.unwrap_or(0);
            seen_task
                .lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buffer[..read]).into_owned());
            if let Some(reply) = &reply {
                let _ = socket.write_all(reply.as_bytes()).await;
            }
        }
    });
    (port, count, seen)
}

fn spawn_token_server(
    status_line: &'static str,
    response_body: &str,
) -> (String, std::thread::JoinHandle<String>) {
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let body_owned = response_body.to_owned();
    let handle = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut reader = BufReader::new(stream);
        let mut content_length = 0usize;
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).unwrap();
            if n == 0 || line == "\r\n" || line == "\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.trim().eq_ignore_ascii_case("content-length")
            {
                content_length = value.trim().parse().unwrap_or(0);
            }
        }
        let mut request_body = vec![0u8; content_length];
        if content_length > 0 {
            reader.read_exact(&mut request_body).unwrap();
        }
        let mut stream = reader.into_inner();
        let response = format!(
            "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_owned}",
            body_owned.len()
        );
        let _ = stream.write_all(response.as_bytes());
        let _ = stream.flush();
        String::from_utf8_lossy(&request_body).into_owned()
    });
    (format!("http://{addr}/oauth2/v2.0/token"), handle)
}

#[test]
fn forbidden_classifies_as_refused_unless_token_or_rate_limit_code() {
    assert_eq!(classify(StatusCode::FORBIDDEN), SourceError::Refused);
    for code in [
        "AccessDenied",
        "Authorization_RequestDenied",
        "ErrorAccessDenied",
        "LicenseRequired",
        "TenantNotProvisioned",
    ] {
        let body = json!({ "error": { "code": code } });
        assert_eq!(
            classify_response(StatusCode::FORBIDDEN, Some(&body)),
            SourceError::Refused,
            "403 {code}"
        );
    }
    let expired = json!({ "error": { "code": "InvalidAuthenticationToken" } });
    assert_eq!(
        classify_response(StatusCode::FORBIDDEN, Some(&expired)),
        SourceError::Unauthorized
    );
}

#[test]
fn classify_graph_keeps_unknown_forbidden_codes_unavailable() {
    let unknown = json!({ "error": { "code": "UnknownGatewayPolicy" } });
    // Azure's strict permission-only policy keeps unknown 403 codes as Unavailable, whereas
    // Entra/Intune's permission-and-licence policy classifies them as Refused.
    assert_eq!(
        classify_response_with(
            StatusCode::FORBIDDEN,
            Some(&unknown),
            RefusalPolicy::PermissionOnly
        ),
        SourceError::Unavailable
    );
    assert_eq!(
        classify_response_with(
            StatusCode::FORBIDDEN,
            Some(&unknown),
            RefusalPolicy::PermissionAndLicence
        ),
        SourceError::Refused
    );

    // Missing or blank error code on 403 still classifies as Refused under both policies.
    assert_eq!(
        classify_response_with(StatusCode::FORBIDDEN, None, RefusalPolicy::PermissionOnly),
        SourceError::Refused
    );
    assert_eq!(
        classify_response_with(
            StatusCode::FORBIDDEN,
            Some(&json!({ "error": { "code": "   " } })),
            RefusalPolicy::PermissionOnly,
        ),
        SourceError::Refused
    );

    // Documented permission-denied codes classify as Refused under PermissionOnly.
    for code in [
        "Authorization_RequestDenied",
        "AccessDenied",
        "ErrorAccessDenied",
        "Forbidden",
        "InsufficientPermissions",
        "AuthorizationFailed",
        "Request_ResourceAccessDenied",
    ] {
        assert_eq!(
            classify_response_with(
                StatusCode::FORBIDDEN,
                Some(&json!({ "error": { "code": code } })),
                RefusalPolicy::PermissionOnly,
            ),
            SourceError::Refused,
            "403 {code}"
        );
    }

    // Token and throttling codes on 403 keep precedence over FORBIDDEN.
    assert_eq!(
        classify_response_with(
            StatusCode::FORBIDDEN,
            Some(&json!({ "error": { "code": "InvalidAuthenticationToken" } })),
            RefusalPolicy::PermissionOnly,
        ),
        SourceError::Unauthorized
    );
    assert_eq!(
        classify_response_with(
            StatusCode::FORBIDDEN,
            Some(&json!({ "error": { "code": "TooManyRequests" } })),
            RefusalPolicy::PermissionOnly,
        ),
        SourceError::RateLimited
    );
    assert_eq!(
        classify_response_with(
            StatusCode::FORBIDDEN,
            Some(&json!({ "error": { "code": "ActivityLimitReached" } })),
            RefusalPolicy::PermissionOnly,
        ),
        SourceError::RateLimited
    );
}

#[test]
fn refusal_policy_keeps_azure_strict_permission_only_while_entra_and_intune_classify_licence_refusals()
 {
    let licence_codes = [
        "Authentication_RequestFromNonPremiumTenantOrB2CTenant",
        "Authentication_RequestFromUnsupportedUserRole",
        "AadPremiumLicenseRequired",
        "BackupRestoreForbidden",
        "TenantNotEnabledForBackupRestore",
        "LicenseRequired",
        "TenantNotProvisioned",
        "NotAllowed",
    ];

    // 402 Payment Required: Unavailable under Azure PermissionOnly, Refused under Entra/Intune.
    for body in [
        None,
        Some(json!({ "error": { "code": "BillingRequired" } })),
        Some(json!({ "error": { "code": "LicenseRequired" } })),
    ] {
        assert_eq!(
            classify_response_with(
                StatusCode::PAYMENT_REQUIRED,
                body.as_ref(),
                RefusalPolicy::PermissionOnly,
            ),
            SourceError::Unavailable,
            "Azure 402 {body:?}"
        );
        assert_eq!(
            classify_response_with(
                StatusCode::PAYMENT_REQUIRED,
                body.as_ref(),
                RefusalPolicy::PermissionAndLicence,
            ),
            SourceError::Refused,
            "Entra/Intune 402 {body:?}"
        );
    }

    // 400 Bad Request with refusal codes: Unavailable under Azure PermissionOnly, Refused under
    // Entra/Intune.
    for code in [
        "NotAllowed",
        "LicenseRequired",
        "Authorization_RequestDenied",
    ] {
        let body = json!({ "error": { "code": code } });
        assert_eq!(
            classify_response_with(
                StatusCode::BAD_REQUEST,
                Some(&body),
                RefusalPolicy::PermissionOnly,
            ),
            SourceError::Unavailable,
            "Azure 400 {code}"
        );
        assert_eq!(
            classify_response_with(
                StatusCode::BAD_REQUEST,
                Some(&body),
                RefusalPolicy::PermissionAndLicence,
            ),
            SourceError::Refused,
            "Entra/Intune 400 {code}"
        );
    }

    // 403/404 with Entra/M365 licence codes: Unavailable under Azure PermissionOnly, Refused under
    // Entra/Intune.
    for code in licence_codes {
        let body = json!({ "error": { "code": code } });
        for status in [StatusCode::FORBIDDEN, StatusCode::NOT_FOUND] {
            assert_eq!(
                classify_response_with(status, Some(&body), RefusalPolicy::PermissionOnly),
                SourceError::Unavailable,
                "Azure {status} {code}"
            );
            assert_eq!(
                classify_response_with(status, Some(&body), RefusalPolicy::PermissionAndLicence),
                SourceError::Refused,
                "Entra/Intune {status} {code}"
            );
        }
    }

    // 404 with a documented Azure permission code still classifies as Refused under both policies.
    for code in [
        "Authorization_RequestDenied",
        "AccessDenied",
        "Request_ResourceAccessDenied",
    ] {
        let body = json!({ "error": { "code": code } });
        assert_eq!(
            classify_response_with(
                StatusCode::NOT_FOUND,
                Some(&body),
                RefusalPolicy::PermissionOnly,
            ),
            SourceError::Refused,
            "Azure 404 {code}"
        );
    }
}

#[test]
fn not_found_distinguishes_resource_not_found_licence_refusal_and_unknown_codes() {
    assert_eq!(classify(StatusCode::NOT_FOUND), SourceError::NotFound);
    for code in [
        "Request_ResourceNotFound",
        "ResourceNotFound",
        "ItemNotFound",
        "NotFound",
    ] {
        let body = json!({ "error": { "code": code } });
        assert_eq!(
            classify_response(StatusCode::NOT_FOUND, Some(&body)),
            SourceError::NotFound,
            "404 {code}"
        );
    }
    for code in [
        "LicenseRequired",
        "licenserequired",
        "TenantNotProvisioned",
        "tenantnotprovisioned",
        "AadPremiumLicenseRequired",
        "TenantNotEnabledForBackupRestore",
    ] {
        let body = json!({ "error": { "code": code } });
        assert_eq!(
            classify_response(StatusCode::NOT_FOUND, Some(&body)),
            SourceError::Refused,
            "404 {code}"
        );
    }
    let empty_code = json!({ "error": { "code": "   " } });
    assert_eq!(
        classify_response(StatusCode::NOT_FOUND, Some(&empty_code)),
        SourceError::NotFound
    );
    let unknown = json!({ "error": { "code": "UnexpectedServiceFailure" } });
    assert_eq!(
        classify_response(StatusCode::NOT_FOUND, Some(&unknown)),
        SourceError::Unavailable
    );
}

#[test]
fn unauthorized_is_never_classified_as_missing_permission() {
    assert_eq!(
        classify(StatusCode::UNAUTHORIZED),
        SourceError::Unauthorized
    );
    for code in [
        "InvalidAuthenticationToken",
        "ExpiredAuthenticationToken",
        "TokenExpired",
        "LifetimeValidationFailed",
    ] {
        let body = json!({ "error": { "code": code } });
        assert_eq!(
            classify_response(StatusCode::UNAUTHORIZED, Some(&body)),
            SourceError::Unauthorized,
            "401 {code}"
        );
    }
    assert_eq!(
        SourceError::Unauthorized.reason(),
        CoverageReason::SourceUnavailable
    );
    assert_ne!(
        SourceError::Unauthorized.reason(),
        CoverageReason::MissingPermission
    );
}

#[test]
fn rate_limited_and_server_errors_classify_deterministically() {
    assert_eq!(
        classify(StatusCode::TOO_MANY_REQUESTS),
        SourceError::RateLimited
    );
    assert_eq!(SourceError::RateLimited.reason(), CoverageReason::RateLimit);
    for code in ["TooManyRequests", "ActivityLimitReached"] {
        let body = json!({ "error": { "code": code } });
        assert_eq!(
            classify_response(StatusCode::SERVICE_UNAVAILABLE, Some(&body)),
            SourceError::RateLimited,
            "rate limit code {code}"
        );
    }
    assert_eq!(
        classify(StatusCode::INTERNAL_SERVER_ERROR),
        SourceError::Unavailable
    );
    assert_eq!(
        classify(StatusCode::SERVICE_UNAVAILABLE),
        SourceError::Unavailable
    );
}

#[test]
fn payment_required_bad_request_and_nested_inner_error_codes_classify_refusals() {
    assert_eq!(classify(StatusCode::PAYMENT_REQUIRED), SourceError::Refused);
    assert_eq!(
        classify_response(
            StatusCode::PAYMENT_REQUIRED,
            Some(&json!({ "error": { "code": "BillingRequired" } }))
        ),
        SourceError::Refused
    );
    assert_eq!(
        classify_response(
            StatusCode::PAYMENT_REQUIRED,
            Some(&json!({ "error": { "code": "InvalidAuthenticationToken" } }))
        ),
        SourceError::Unauthorized
    );

    for code in [
        "LicenseRequired",
        "TenantNotProvisioned",
        "AadPremiumLicenseRequired",
    ] {
        let top = json!({ "error": { "code": code } });
        let nested_camel = json!({
            "error": {
                "code": "BadRequest",
                "innerError": { "code": code }
            }
        });
        let nested_lower = json!({
            "error": {
                "code": "ResourceNotFound",
                "innerError": {
                    "code": "OuterWrapper",
                    "innererror": { "code": code }
                }
            }
        });
        for status in [
            StatusCode::BAD_REQUEST,
            StatusCode::PAYMENT_REQUIRED,
            StatusCode::NOT_FOUND,
        ] {
            for body in [&top, &nested_camel, &nested_lower] {
                assert_eq!(
                    classify_response(status, Some(body)),
                    SourceError::Refused,
                    "{status} {code} {body}"
                );
            }
        }
    }

    // Plain 400 without a licence/permission code stays Unavailable.
    assert_eq!(
        classify_response(
            StatusCode::BAD_REQUEST,
            Some(&json!({ "error": { "code": "InvalidFilterClause" } }))
        ),
        SourceError::Unavailable
    );
    // Nested token expiry overrides HTTP 400/403/404.
    assert_eq!(
        classify_response(
            StatusCode::BAD_REQUEST,
            Some(&json!({
                "error": {
                    "code": "BadRequest",
                    "innerError": { "code": "ExpiredAuthenticationToken" }
                }
            }))
        ),
        SourceError::Unauthorized
    );
}

#[test]
fn evolvable_enum_header_applies_only_to_backup_alerts_v2_audit_log_queries_and_risk_detections() {
    for url in [
        format!("{GRAPH}/solutions/backupRestore"),
        format!("{GRAPH}/solutions/backupRestore/protectionPolicies?$skiptoken=next"),
        format!("{GRAPH}/security/alerts_v2"),
        format!("{GRAPH}/security/alerts_v2?$filter=status%20ne%20%27resolved%27"),
        format!("{GRAPH}/security/alerts_v2/alert-1"),
        format!("{GRAPH}/security/auditLog/queries"),
        format!("{GRAPH}/security/auditLog/queries?$skiptoken=next"),
        format!("{GRAPH}/security/auditLog/queries/11111111-2222-4333-8444-555555555555/records"),
        format!("{GRAPH}/security/alerts_V2?$skiptoken=page2"),
        format!("{GRAPH}/security/auditLog/QUERIES"),
        format!("{GRAPH}/identityProtection/riskDetections?$top=500"),
        format!("{GRAPH}/identityProtection/riskDetections?$top=1&$select=id"),
        format!("{GRAPH}/identityProtection/RISKDETECTIONS?$skiptoken=page2"),
    ] {
        assert!(
            needs_unknown_enum_members_header(&url),
            "expected Prefer header on {url}"
        );
        let graph = Graph::new(reqwest::Client::new(), "synthetic-test-token".to_owned());
        let request = graph.build_request(&url).unwrap();
        assert_eq!(
            request
                .headers()
                .get("Prefer")
                .and_then(|value| value.to_str().ok()),
            Some(PREFER_INCLUDE_UNKNOWN_ENUM_MEMBERS),
            "missing Prefer header on built request for {url}"
        );
    }

    for url in [
        format!("{GRAPH}/admin/sharepoint/settings"),
        format!("{GRAPH}/security/secureScores?$top=1"),
        format!("{GRAPH}/security/secureScoreControlProfiles"),
        format!("{GRAPH}/security/alerts_v2_other"),
        format!("{GRAPH}/security/auditLog/queriesOther"),
        format!("{GRAPH}/identityProtection/riskDetectionsOther"),
        format!("{GRAPH}/identityProtection/riskyUsers"),
        format!("{GRAPH}/users"),
        "https://graph.example.com/v1.0/security/alerts_v2".to_owned(),
        "https://graph.example.com/v1.0/security/auditLog/queries".to_owned(),
        "https://graph.example.com/v1.0/identityProtection/riskDetections?$top=500".to_owned(),
    ] {
        assert!(
            !needs_unknown_enum_members_header(&url),
            "unexpected Prefer header on {url}"
        );
        if url.starts_with(&format!("{GRAPH}/")) {
            let graph = Graph::new(reqwest::Client::new(), "synthetic-test-token".to_owned());
            let request = graph.build_request(&url).unwrap();
            assert!(
                request.headers().get("Prefer").is_none(),
                "unexpected Prefer header on built request for {url}"
            );
        }
    }
}

#[tokio::test]
async fn graph_v1_url_validation_rejects_traversal_non_default_ports_and_userinfo() {
    let graph = Graph::new(reqwest::Client::new(), "synthetic-test-token".to_owned());
    let bad_urls = [
        "https://graph.microsoft.com/v1.0/../beta/security/alerts_v2",
        "https://graph.microsoft.com/v1.0/security/../../beta/users",
        "https://graph.microsoft.com:8443/v1.0/security/alerts_v2",
        "https://user@graph.microsoft.com/v1.0/security/alerts_v2",
        "https://user:pass@graph.microsoft.com/v1.0/security/alerts_v2",
        "http://graph.microsoft.com/v1.0/security/alerts_v2",
        "https://graph.microsoft.com/v1.0/",
        "https://graph.microsoft.com/v1.0",
        "https://graph.microsoft.com/v1.0.evil.com/users",
        "https://graph.microsoft.com/v1.0@evil.com/users",
        "https://graph.microsoft.com.evil.com/v1.0/users",
        "https://graph.microsoft.com/beta/users",
    ];
    for bad in bad_urls {
        assert!(
            !needs_unknown_enum_members_header(bad),
            "bad URL must not match Prefer: {bad}"
        );
        assert_eq!(
            graph.build_request(bad).unwrap_err(),
            SourceError::Unavailable,
            "build_request must reject {bad}"
        );

        // Rejected as page-1 URL.
        let empty_fetch = StaticFetch(HashMap::new());
        let initial = list_all(&empty_fetch, bad.to_owned()).await;
        assert_eq!(initial.gap, Some(SourceError::Unavailable), "page 1 {bad}");

        // Rejected as @odata.nextLink.
        let page1 = format!("{GRAPH}/security/alerts_v2");
        let fetch = StaticFetch(HashMap::from([(
            page1.clone(),
            Ok(json!({ "value": [{ "id": "a1" }], "@odata.nextLink": bad })),
        )]));
        let listing = list_all(&fetch, page1).await;
        assert_eq!(
            listing.gap,
            Some(SourceError::PaginationGap),
            "nextLink {bad}"
        );
        assert_eq!(listing.items.len(), 1);
    }

    // Normalized page-1 URL detects cycle against uppercase host / explicit default port :443.
    let page1 = format!("{GRAPH}/security/alerts_v2");
    let fetch = StaticFetch(HashMap::from([(
        page1.clone(),
        Ok(json!({
            "value": [{ "id": "a1" }],
            "@odata.nextLink": "https://GRAPH.MICROSOFT.COM:443/v1.0/security/alerts_v2"
        })),
    )]));
    let listing = list_all(&fetch, page1).await;
    assert_eq!(listing.gap, Some(SourceError::PaginationGap));
    assert_eq!(listing.items.len(), 1);
}

#[tokio::test]
async fn graph_token_never_reaches_non_graph_hosts_or_off_host_next_links_or_redirects() {
    let reply = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: application/json\r\n",
        "Content-Length: 10\r\n",
        "Connection: close\r\n\r\n",
        "{\"id\":\"1\"}"
    )
    .to_owned();
    let (port, count, seen) = tcp_listener(Some(reply)).await;
    let graph = Graph::new(
        http_client().unwrap(),
        "local-graph-bearer-token".to_owned(),
    );

    let non_graph_urls = [
        format!("http://127.0.0.1:{port}/v1.0/users/u1"),
        format!("https://graph.microsoft.com@127.0.0.1:{port}/v1.0/users/u1"),
        format!("https://127.0.0.1:{port}/{GRAPH}/users/u1"),
        "https://management.azure.com/subscriptions/s1".to_owned(),
        "https://graph.microsoft.com.example.invalid/v1.0/users/u1".to_owned(),
        "https://graph.microsoft.com/beta/users/u1".to_owned(),
        GRAPH.to_owned(),
    ];
    for url in &non_graph_urls {
        assert_eq!(
            graph.get(url.clone()).await,
            Err(SourceError::Unavailable),
            "Graph::get must reject non-Graph URL {url}"
        );
    }

    // First page returns an off-host @odata.nextLink pointing to our local listener; list_all
    // must stop with PaginationGap, preserve page 1 items, and send zero bytes to the listener.
    struct FirstPageThenGraph {
        start: String,
        first: Value,
        graph: Graph,
    }
    impl Fetch for FirstPageThenGraph {
        async fn get(&self, url: String) -> Result<Value, SourceError> {
            if url == self.start {
                return Ok(self.first.clone());
            }
            self.graph.get(url).await
        }
    }

    let start = format!("{GRAPH}/deviceManagement/managedDevices");
    let fetch = FirstPageThenGraph {
        start: start.clone(),
        first: json!({
            "value": [{ "id": "dev-1" }],
            "@odata.nextLink": format!("http://127.0.0.1:{port}/v1.0/deviceManagement/managedDevices?$skiptoken=2"),
        }),
        graph: Graph::new(
            http_client().unwrap(),
            "local-graph-bearer-token".to_owned(),
        ),
    };
    let listing = list_all(&fetch, start).await;
    assert_eq!(listing.items.len(), 1);
    assert_eq!(listing.gap, Some(SourceError::PaginationGap));

    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        count.load(Ordering::SeqCst),
        0,
        "no Graph request may ever leave the process for a non-Graph host"
    );
    assert!(seen.lock().unwrap().is_empty());

    // The shared HTTP client must not follow HTTP 302 redirects to another host.
    let (target, target_count, _) = tcp_listener(None).await;
    let (redirect_port, redirect_count, redirect_seen) = tcp_listener(Some(format!(
        "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{target}/elsewhere\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
    )))
    .await;
    let response = http_client()
        .unwrap()
        .get(format!("http://127.0.0.1:{redirect_port}/first"))
        .bearer_auth("local-graph-bearer-token")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FOUND);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(redirect_count.load(Ordering::SeqCst), 1);
    assert!(redirect_seen.lock().unwrap()[0].contains("local-graph-bearer-token"));
    assert_eq!(
        target_count.load(Ordering::SeqCst),
        0,
        "redirect target must never receive the bearer token"
    );
}

#[test]
fn retry_after_parses_delay_seconds_http_dates_overflow_and_invalid() {
    let fixed_now = DateTime::parse_from_rfc3339("2026-12-08T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);

    assert_eq!(retry_after_saturating("0", fixed_now), Some(Duration::ZERO));
    assert_eq!(
        retry_after_saturating("5", fixed_now),
        Some(Duration::from_secs(5))
    );
    assert_eq!(
        retry_after_saturating("  42 \t", fixed_now),
        Some(Duration::from_secs(42))
    );
    assert_eq!(
        retry_after_saturating(&u64::MAX.to_string(), fixed_now),
        Some(Duration::from_secs(u64::MAX))
    );
    // Overflowing ASCII digits saturate to Duration::MAX (never None) so deadline checks reject
    // them immediately instead of falling back to short backoff.
    assert_eq!(
        retry_after_saturating("18446744073709551616", fixed_now),
        Some(Duration::MAX)
    );
    assert_eq!(
        retry_after_saturating("99999999999999999999999999999", fixed_now),
        Some(Duration::MAX)
    );

    // IMF-fixdate (future, equal, past)
    assert_eq!(
        retry_after_saturating("Tue, 08 Dec 2026 10:00:07 GMT", fixed_now),
        Some(Duration::from_secs(7))
    );
    assert_eq!(
        retry_after_saturating("Tue, 08 Dec 2026 10:00:00 GMT", fixed_now),
        Some(Duration::ZERO)
    );
    assert_eq!(
        retry_after_saturating("Tue, 08 Dec 2026 09:59:00 GMT", fixed_now),
        Some(Duration::ZERO)
    );

    // ANSI C asctime() (single-digit space-padded day, double-digit day, and past)
    assert_eq!(
        retry_after_saturating("Tue Dec  8 10:00:12 2026", fixed_now),
        Some(Duration::from_secs(12))
    );
    let dec_18 = DateTime::parse_from_rfc3339("2026-12-18T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(
        retry_after_saturating("Fri Dec 18 10:00:20 2026", dec_18),
        Some(Duration::from_secs(20))
    );
    assert_eq!(
        retry_after_saturating("Tue Dec  8 09:59:50 2026", fixed_now),
        Some(Duration::ZERO)
    );

    // Obsolete RFC 850: 50-year sliding window resolves years before validating leap days and
    // weekdays, handling 2070..=2076, past years, invalid weekdays, and century rollover.
    assert_eq!(
        retry_after_saturating("Tuesday, 08-Dec-26 10:00:15 GMT", fixed_now),
        Some(Duration::from_secs(15))
    );
    assert_eq!(
        retry_after_saturating("Sunday, 06-Nov-94 08:49:37 GMT", fixed_now),
        Some(Duration::ZERO)
    );
    let rfc850_2070 = retry_after_saturating("Monday, 08-Dec-70 10:00:00 GMT", fixed_now);
    assert!(
        rfc850_2070.is_some_and(|wait| wait > Duration::from_secs(40 * 365 * 86_400)),
        "expected 2070-12-08 (~44 years ahead), got {rfc850_2070:?}"
    );
    let rfc850_leap_2076 = retry_after_saturating("Saturday, 29-Feb-76 10:00:00 GMT", fixed_now);
    assert!(
        rfc850_leap_2076.is_some_and(|wait| wait > Duration::from_secs(49 * 365 * 86_400)),
        "expected 2076-02-29 (~49.2 years ahead), got {rfc850_leap_2076:?}"
    );
    assert_eq!(
        retry_after_saturating("Tuesday, 08-Dec-70 10:00:00 GMT", fixed_now),
        None
    );
    assert_eq!(
        retry_after_saturating("Thursday, 08-Dec-77 10:00:00 GMT", fixed_now),
        Some(Duration::ZERO)
    );
    let end_2099 = DateTime::parse_from_rfc3339("2099-12-31T23:59:55Z")
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(
        retry_after_saturating("Friday, 01-Jan-00 00:00:05 GMT", end_2099),
        Some(Duration::from_secs(10))
    );

    for invalid in ["", "   ", "-1", "+5", "12.5", "abc", "not-a-valid-header"] {
        assert_eq!(
            retry_after_saturating(invalid, fixed_now),
            None,
            "expected None for invalid Retry-After {invalid:?}"
        );
    }
}

#[tokio::test]
async fn graph_get_honours_retry_after_and_stops_at_retry_budget_or_deadline() {
    let target_url = format!("{GRAPH}/identityProtection/riskDetections?$top=500");
    let fixed_now = DateTime::parse_from_rfc3339("2026-12-08T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);

    // 1. 429 with Retry-After: 1 within deadline sleeps >= ~800ms and succeeds on attempt 2.
    let (origin, hits, task) = spawn_scripted(vec![
        Scripted::too_many_requests(Some("1")),
        Scripted::ok(json!({ "value": [{ "id": "rd-1" }] })),
    ])
    .await;
    let started = Instant::now();
    let graph = Graph::new(http_client().unwrap(), "synthetic-test-token".to_owned())
        .with_graph_origin(&origin)
        .with_backoff_unit(Duration::from_millis(5))
        .with_deadline(Instant::now() + Duration::from_secs(5));
    let body = graph.get(target_url.clone()).await.unwrap();
    assert_eq!(body["value"][0]["id"], "rd-1");
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert!(
        started.elapsed() >= Duration::from_millis(800),
        "expected Retry-After: 1 delay, elapsed {:?}",
        started.elapsed()
    );
    task.abort();

    // 2. 429 with Retry-After: 0 falls back to backoff_unit and recovers to 200.
    let (origin, hits, task) = spawn_scripted(vec![
        Scripted::too_many_requests(Some("0")),
        Scripted::ok(json!({ "value": [] })),
    ])
    .await;
    let graph = Graph::new(http_client().unwrap(), "synthetic-test-token".to_owned())
        .with_graph_origin(&origin)
        .with_backoff_unit(Duration::from_millis(1))
        .with_deadline(Instant::now() + Duration::from_secs(5));
    assert_eq!(
        graph.get(target_url.clone()).await,
        Ok(json!({ "value": [] }))
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    task.abort();

    // 3. 429 with future HTTP-date Retry-After honours the wait and recovers to 200.
    let (origin, hits, task) = spawn_scripted(vec![
        Scripted::too_many_requests(Some("Tue, 08 Dec 2026 10:00:01 GMT")),
        Scripted::ok(json!({ "value": [{ "id": "rd-date" }] })),
    ])
    .await;
    let started = Instant::now();
    let graph = Graph::new(http_client().unwrap(), "synthetic-test-token".to_owned())
        .with_graph_origin(&origin)
        .with_backoff_unit(Duration::from_millis(1))
        .with_now(fixed_now)
        .with_deadline(Instant::now() + Duration::from_secs(5));
    assert_eq!(
        graph.get(target_url.clone()).await.unwrap()["value"][0]["id"],
        "rd-date"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 2);
    assert!(started.elapsed() >= Duration::from_millis(800));
    task.abort();

    // 4. Two transient 429s without Retry-After use exponential backoff and recover to 200.
    let (origin, hits, task) = spawn_scripted(vec![
        Scripted::too_many_requests(None),
        Scripted::too_many_requests(None),
        Scripted::ok(json!({ "value": [] })),
    ])
    .await;
    let graph = Graph::new(http_client().unwrap(), "synthetic-test-token".to_owned())
        .with_graph_origin(&origin)
        .with_backoff_unit(Duration::from_millis(1))
        .with_deadline(Instant::now() + Duration::from_secs(5));
    assert_eq!(
        graph.get(target_url.clone()).await,
        Ok(json!({ "value": [] }))
    );
    assert_eq!(hits.load(Ordering::SeqCst), 3);
    task.abort();

    // 5. Retry-After past deadline (3600, far-future HTTP-date, overflowing digits) fails
    // immediately after 1 attempt with RateLimited.
    for header_val in [
        "3600",
        "Tue, 08 Dec 2026 11:00:00 GMT",
        "99999999999999999999999999999",
    ] {
        let (origin, hits, task) = spawn_scripted(vec![
            Scripted::too_many_requests(Some(header_val)),
            Scripted::ok(json!({ "value": [] })),
        ])
        .await;
        let started = Instant::now();
        let graph = Graph::new(http_client().unwrap(), "synthetic-test-token".to_owned())
            .with_graph_origin(&origin)
            .with_backoff_unit(Duration::from_millis(5))
            .with_now(fixed_now)
            .with_deadline(Instant::now() + Duration::from_secs(5));
        assert_eq!(
            graph.get(target_url.clone()).await,
            Err(SourceError::RateLimited),
            "header {header_val} must stop immediately"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(started.elapsed() < Duration::from_secs(1));
        task.abort();
    }

    // 6. Consecutive 429s without Retry-After stop at BACKOFF_DOUBLINGS + 2 attempts.
    let (origin, hits, task) = spawn_scripted(vec![Scripted::too_many_requests(None)]).await;
    let graph = Graph::new(http_client().unwrap(), "synthetic-test-token".to_owned())
        .with_graph_origin(&origin)
        .with_backoff_unit(Duration::from_millis(1))
        .with_deadline(Instant::now() + Duration::from_secs(5));
    assert_eq!(
        graph.get(target_url.clone()).await,
        Err(SourceError::RateLimited)
    );
    assert_eq!(hits.load(Ordering::SeqCst), BACKOFF_DOUBLINGS as usize + 2);
    task.abort();

    // 7. renew_deadline extends an expired client deadline.
    let (origin, hits, task) = spawn_scripted(vec![Scripted::ok(json!({ "value": [] }))]).await;
    let expired = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .unwrap_or_else(Instant::now);
    let graph = Graph::new(http_client().unwrap(), "synthetic-test-token".to_owned())
        .with_graph_origin(&origin)
        .with_deadline(expired);
    assert_eq!(
        graph.get(target_url.clone()).await,
        Err(SourceError::Unavailable)
    );
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    graph.renew_deadline();
    assert_eq!(
        graph.get(target_url.clone()).await.unwrap(),
        json!({ "value": [] })
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    task.abort();

    // 8. HTTP 204 No Content returns {} only when allow_no_content() is enabled (Intune), and
    // Unavailable under the default strict JSON object decoder (Azure/Entra).
    let (origin, _, task) = spawn_scripted(vec![Scripted::no_content()]).await;
    let strict_graph = Graph::new(http_client().unwrap(), "synthetic-test-token".to_owned())
        .with_graph_origin(&origin)
        .with_deadline(Instant::now() + Duration::from_secs(5));
    assert_eq!(
        strict_graph.get(target_url.clone()).await,
        Err(SourceError::Unavailable)
    );
    let lenient_graph = Graph::new(http_client().unwrap(), "synthetic-test-token".to_owned())
        .with_graph_origin(&origin)
        .allow_no_content()
        .with_deadline(Instant::now() + Duration::from_secs(5));
    assert_eq!(lenient_graph.get(target_url).await, Ok(json!({})));
    task.abort();
}

#[tokio::test]
async fn non_json_and_close_delimited_truncated_graph_error_bodies_return_unavailable() {
    let probe_url = format!("{GRAPH}/users?$top=1&$select=id");
    let user_url = format!("{GRAPH}/users/aaaa1111-1111-4111-8111-111111111111");

    // Valid-framed HTML 403 proxy/WAF response must return Unavailable, not Refused.
    let html_body = "<html><body><h1>403 Forbidden</h1><p>Blocked by proxy</p></body></html>";
    let html_403 = [
        "HTTP/1.1 403 Forbidden",
        "Content-Type: text/html",
        &format!("Content-Length: {}", html_body.len()),
        "Connection: close",
        "",
        html_body,
    ]
    .join("\r\n");
    let (origin, handle) = spawn_raw_http_once(html_403);
    let graph = Graph::new(http_client().unwrap(), "graph-tok".to_owned())
        .with_v1_base(&origin)
        .with_refusal_policy(RefusalPolicy::PermissionOnly)
        .with_deadline(Instant::now() + Duration::from_secs(5));
    let err = graph.get(probe_url.clone()).await;
    handle.join().unwrap();
    assert_eq!(err, Err(SourceError::Unavailable));

    // Close-delimited truncated JSON 403 must return Unavailable, not Refused.
    let close_delimited_403 = concat!(
        "HTTP/1.1 403 Forbidden\r\n",
        "Content-Type: application/json\r\n",
        "Connection: close\r\n\r\n",
        "{\"error\":{\"code\":\"InvalidAuthenticationToken\""
    );
    let (origin, handle) = spawn_raw_http_once(close_delimited_403);
    let graph = Graph::new(http_client().unwrap(), "graph-tok".to_owned())
        .with_v1_base(&origin)
        .with_refusal_policy(RefusalPolicy::PermissionOnly)
        .with_deadline(Instant::now() + Duration::from_secs(5));
    let err = graph.get(probe_url.clone()).await;
    handle.join().unwrap();
    assert_eq!(err, Err(SourceError::Unavailable));

    // Close-delimited truncated JSON 404 must return Unavailable, not NotFound.
    let close_delimited_404 = concat!(
        "HTTP/1.1 404 Not Found\r\n",
        "Content-Type: application/json\r\n",
        "Connection: close\r\n\r\n",
        "{\"error\":{\"code\":\"Authorization_RequestDenied\""
    );
    let (origin, handle) = spawn_raw_http_once(close_delimited_404);
    let graph = Graph::new(http_client().unwrap(), "graph-tok".to_owned())
        .with_v1_base(&origin)
        .with_refusal_policy(RefusalPolicy::PermissionOnly)
        .with_deadline(Instant::now() + Duration::from_secs(5));
    let err = graph.get(user_url).await;
    handle.join().unwrap();
    assert_eq!(err, Err(SourceError::Unavailable));

    // Empty and whitespace-only 403 bodies preserve Refused classification.
    for reply in [
        concat!(
            "HTTP/1.1 403 Forbidden\r\n",
            "Content-Length: 0\r\n",
            "Connection: close\r\n\r\n"
        ),
        concat!(
            "HTTP/1.1 403 Forbidden\r\n",
            "Content-Length: 3\r\n",
            "Connection: close\r\n\r\n",
            " \r\n"
        ),
    ] {
        let (origin, handle) = spawn_raw_http_once(reply);
        let graph = Graph::new(http_client().unwrap(), "graph-tok".to_owned())
            .with_v1_base(&origin)
            .with_refusal_policy(RefusalPolicy::PermissionOnly)
            .with_deadline(Instant::now() + Duration::from_secs(5));
        let err = graph.get(probe_url.clone()).await;
        handle.join().unwrap();
        assert_eq!(err, Err(SourceError::Refused));
    }

    assert_eq!(
        decode_response(
            StatusCode::NO_CONTENT,
            b"",
            true,
            RefusalPolicy::PermissionAndLicence
        ),
        Ok(json!({}))
    );
    assert_eq!(
        decode_response(
            StatusCode::NO_CONTENT,
            b"",
            false,
            RefusalPolicy::PermissionAndLicence
        ),
        Err(SourceError::Unavailable)
    );
}

#[tokio::test]
async fn token_auth_handles_secret_rsa_cert_non_rsa_key_and_error_classification() {
    let dir = tempfile::tempdir().unwrap();
    let client = http_client().unwrap();

    // 1. ClientSecret posts client_credentials with GRAPH_SCOPE.
    let secret_file = dir.path().join("secret");
    std::fs::write(&secret_file, "fixture-graph-secret\n").unwrap();
    let secret_creds = Credentials::ClientSecret {
        client_id: TEST_CLIENT_ID.to_owned(),
        file: secret_file,
    };
    let (endpoint, server) = spawn_token_server("200 OK", r#"{"access_token":"secret-tok"}"#);
    let got = token_for_scope_at(&client, &endpoint, TEST_TENANT, &secret_creds, GRAPH_SCOPE)
        .await
        .unwrap();
    assert_eq!(got, "secret-tok");
    let form: HashMap<String, String> =
        url::form_urlencoded::parse(server.join().unwrap().as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
    assert_eq!(
        form.get("grant_type").map(String::as_str),
        Some("client_credentials")
    );
    assert_eq!(
        form.get("client_id").map(String::as_str),
        Some(TEST_CLIENT_ID)
    );
    assert_eq!(
        form.get("client_secret").map(String::as_str),
        Some("fixture-graph-secret")
    );
    assert_eq!(form.get("scope").map(String::as_str), Some(GRAPH_SCOPE));

    // 2. RSA certificate signs a PS256 client assertion with x5t#S256 and tenant audience.
    let pem = open_compliance_core::test_support::rsa_certificate_pem();
    let pem_file = dir.path().join("cert.pem");
    std::fs::write(&pem_file, pem).unwrap();
    let cert_creds = Credentials::ClientCertificate {
        client_id: TEST_CLIENT_ID.to_owned(),
        file: pem_file,
    };
    let (cert_endpoint, cert_server) =
        spawn_token_server("200 OK", r#"{"access_token":"cert-tok"}"#);
    let got = token_for_scope_at(
        &client,
        &cert_endpoint,
        TEST_TENANT,
        &cert_creds,
        GRAPH_SCOPE,
    )
    .await
    .unwrap();
    assert_eq!(got, "cert-tok");
    let cert_form: HashMap<String, String> =
        url::form_urlencoded::parse(cert_server.join().unwrap().as_bytes())
            .map(|(k, v)| (k.into_owned(), v.into_owned()))
            .collect();
    assert_eq!(
        cert_form.get("client_assertion_type").map(String::as_str),
        Some(ASSERTION_TYPE)
    );
    let jwt = cert_form.get("client_assertion").unwrap();
    let header = jsonwebtoken::decode_header(jwt).unwrap();
    assert_eq!(header.alg, jsonwebtoken::Algorithm::PS256);
    assert_eq!(header.x5t_s256, thumbprint(pem));
    let claims: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(jwt.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(claims["aud"], token_endpoint(TEST_TENANT).as_str());
    assert_eq!(claims["iss"], TEST_CLIENT_ID);
    assert_eq!(claims["sub"], TEST_CLIENT_ID);

    // 3. EC private key is classified as NotRsaKey, while missing/empty file is Unreadable.
    let ec_key = dir.path().join("ec-key.pem");
    let generated = Command::new("openssl")
        .args([
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
        ])
        .arg(&ec_key)
        .output()
        .unwrap();
    assert!(generated.status.success());
    let ec_pem = std::fs::read_to_string(&ec_key).unwrap();
    assert_eq!(
        client_assertion(&ec_pem, TEST_CLIENT_ID, &token_endpoint(TEST_TENANT)),
        Err(AuthError::NotRsaKey)
    );
    let missing_creds = Credentials::ClientSecret {
        client_id: TEST_CLIENT_ID.to_owned(),
        file: dir.path().join("does-not-exist"),
    };
    assert_eq!(
        auth::graph_token(&client, TEST_TENANT, &missing_creds).await,
        Err(AuthError::Unreadable)
    );

    // 4. Token error classification preserves transient 429/408/temporarily_unavailable/server_error
    // as Unavailable while classifying credential refusals as Refused.
    assert_eq!(token_status(StatusCode::OK), Ok(()));
    assert_eq!(
        token_status(StatusCode::TOO_MANY_REQUESTS),
        Err(AuthError::Unavailable)
    );
    assert_eq!(
        token_status(StatusCode::REQUEST_TIMEOUT),
        Err(AuthError::Unavailable)
    );
    assert_eq!(
        token_status(StatusCode::UNAUTHORIZED),
        Err(AuthError::Refused)
    );
    assert_eq!(
        token_error_status(
            StatusCode::BAD_REQUEST,
            Some(&json!({ "error": "temporarily_unavailable" }))
        ),
        Err(AuthError::Unavailable)
    );
    assert_eq!(
        token_error_status(
            StatusCode::TOO_MANY_REQUESTS,
            Some(&json!({ "error": "invalid_grant" }))
        ),
        Err(AuthError::Unavailable)
    );
    assert_eq!(
        token_error_status(
            StatusCode::BAD_REQUEST,
            Some(&json!({ "error": "invalid_client" }))
        ),
        Err(AuthError::Refused)
    );
}

#[tokio::test]
async fn paging_supports_lease_callback_and_deadline_cutoff_without_losing_prior_items() {
    let page1 = format!("{GRAPH}/users");
    let page2 = format!("{GRAPH}/users?$skiptoken=p2");
    let page3 = format!("{GRAPH}/users?$skiptoken=p3");

    // 1. Multi-page listing invokes lease callback before each subsequent page.
    let fetch = StaticFetch(HashMap::from([
        (
            page1.clone(),
            Ok(json!({ "value": [{ "id": "u1" }], "@odata.nextLink": page2 })),
        ),
        (
            page2.clone(),
            Ok(json!({ "value": [{ "id": "u2" }], "@odata.nextLink": page3 })),
        ),
        (page3.clone(), Ok(json!({ "value": [{ "id": "u3" }] }))),
    ]));
    let renewals = AtomicUsize::new(0);
    let listing = list_all_with_lease(&fetch, page1.clone(), || async {
        renewals.fetch_add(1, Ordering::SeqCst);
        Ok::<(), ()>(())
    })
    .await
    .unwrap();
    assert_eq!(listing.gap, None);
    assert_eq!(listing.items.len(), 3);
    assert_eq!(renewals.load(Ordering::SeqCst), 2);

    // 2. Early stop from lease callback aborts pagination cleanly.
    let stopped = list_all_with_lease(&fetch, page1.clone(), || async { Err("closed") }).await;
    assert_eq!(stopped, Err("closed"));

    // 3. list_all_until reports deadline_exceeded when a later page times out, keeping page 1.
    struct SlowPage2 {
        page1: String,
        page2: String,
    }
    impl Fetch for SlowPage2 {
        async fn get(&self, url: String) -> Result<Value, SourceError> {
            if url == self.page1 {
                Ok(json!({ "value": [{ "id": "u1" }], "@odata.nextLink": self.page2 }))
            } else {
                tokio::time::sleep(Duration::from_secs(2)).await;
                Ok(json!({ "value": [{ "id": "u2" }] }))
            }
        }
    }
    let slow = SlowPage2 {
        page1: page1.clone(),
        page2: page2.clone(),
    };
    let bounded = list_all_until(
        &slow,
        page1.clone(),
        Instant::now() + Duration::from_millis(50),
    )
    .await;
    assert!(bounded.deadline_exceeded);
    assert_eq!(bounded.gap, Some(SourceError::Unavailable));
    assert_eq!(bounded.items.len(), 1);

    // 4. list_all_until reaches the post-fetch deadline guard: RateLimited returning at/after
    // deadline is preserved, while a non-RateLimited error (Unavailable) returning at/after
    // deadline still sets deadline_exceeded = true.
    struct ErrorAtDeadlineFetch {
        deadline: Instant,
        error: SourceError,
        completed: AtomicBool,
    }
    impl Fetch for ErrorAtDeadlineFetch {
        async fn get(&self, _url: String) -> Result<Value, SourceError> {
            // Advance past `deadline` inside one poll without yielding so `timeout_at` resolves to
            // `Ok(Err(self.error))` (not `Err(Elapsed)`) while `Instant::now() >= deadline` holds
            // when `list_all_core` evaluates its error guard.
            if let Some(remaining) = self.deadline.checked_duration_since(Instant::now()) {
                std::thread::sleep(remaining + Duration::from_millis(5));
            }
            while Instant::now() < self.deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            self.completed.store(true, Ordering::SeqCst);
            Err(self.error)
        }
    }

    let rl_deadline = Instant::now() + Duration::from_millis(50);
    let rate_limited = ErrorAtDeadlineFetch {
        deadline: rl_deadline,
        error: SourceError::RateLimited,
        completed: AtomicBool::new(false),
    };
    let bounded_rl = list_all_until(&rate_limited, page1.clone(), rl_deadline).await;
    assert!(
        rate_limited.completed.load(Ordering::SeqCst),
        "RateLimited fetch must complete inside timeout_at to reach the post-fetch guard"
    );
    assert!(!bounded_rl.deadline_exceeded);
    assert_eq!(bounded_rl.gap, Some(SourceError::RateLimited));

    let unavail_deadline = Instant::now() + Duration::from_millis(50);
    let unavailable = ErrorAtDeadlineFetch {
        deadline: unavail_deadline,
        error: SourceError::Unavailable,
        completed: AtomicBool::new(false),
    };
    let bounded_unavail = list_all_until(&unavailable, page1.clone(), unavail_deadline).await;
    assert!(
        unavailable.completed.load(Ordering::SeqCst),
        "Unavailable fetch must complete inside timeout_at to reach the post-fetch guard"
    );
    assert!(bounded_unavail.deadline_exceeded);
    assert_eq!(bounded_unavail.gap, Some(SourceError::Unavailable));

    // 5. Missing value array and non-string @odata.nextLink fail closed.
    let missing_value = StaticFetch(HashMap::from([(page1.clone(), Ok(json!({})))]));
    assert_eq!(
        list_all(&missing_value, page1.clone()).await.gap,
        Some(SourceError::Unavailable)
    );
    let non_string_next = StaticFetch(HashMap::from([(
        page1.clone(),
        Ok(json!({ "value": [{ "id": "u1" }], "@odata.nextLink": 42 })),
    )]));
    let non_string_res = list_all(&non_string_next, page1).await;
    assert_eq!(non_string_res.items.len(), 1);
    assert_eq!(non_string_res.gap, Some(SourceError::PaginationGap));
}

#[tokio::test]
async fn next_link_fragment_only_difference_raises_pagination_gap() {
    struct FragmentLoopFetch {
        pages: Vec<Value>,
        calls: AtomicUsize,
    }
    impl Fetch for FragmentLoopFetch {
        async fn get(&self, _url: String) -> Result<Value, SourceError> {
            let idx = self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(self
                .pages
                .get(idx)
                .cloned()
                .unwrap_or_else(|| json!({ "value": [] })))
        }
    }

    // Two @odata.nextLink values that differ only by #fragment (#1 vs #2) must raise PaginationGap
    // instead of looping, while preserving items collected before the cycle.
    let page1 = format!("{GRAPH}/users");
    let page2_base = format!("{GRAPH}/users?$skiptoken=p2");
    let fetch = FragmentLoopFetch {
        pages: vec![
            json!({
                "value": [{ "id": "u1" }],
                "@odata.nextLink": format!("{page2_base}#1"),
            }),
            json!({
                "value": [{ "id": "u2" }],
                "@odata.nextLink": format!("{page2_base}#2"),
            }),
            json!({ "value": [{ "id": "u3" }] }),
        ],
        calls: AtomicUsize::new(0),
    };
    let listing = list_all(&fetch, page1.clone()).await;
    assert_eq!(listing.gap, Some(SourceError::PaginationGap));
    assert_eq!(listing.items.len(), 2);
    assert_eq!(fetch.calls.load(Ordering::SeqCst), 2);

    // A @odata.nextLink repeating page 1 with a #fragment also raises PaginationGap.
    let self_cycle = FragmentLoopFetch {
        pages: vec![
            json!({
                "value": [{ "id": "u1" }],
                "@odata.nextLink": format!("{page1}#again"),
            }),
            json!({ "value": [{ "id": "u2" }] }),
        ],
        calls: AtomicUsize::new(0),
    };
    let self_listing = list_all(&self_cycle, page1).await;
    assert_eq!(self_listing.gap, Some(SourceError::PaginationGap));
    assert_eq!(self_listing.items.len(), 1);
    assert_eq!(self_cycle.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn client_assertion_signs_and_verifies_ps256_signature() {
    use base64::engine::general_purpose::STANDARD;
    use ring::signature::{RSA_PSS_2048_8192_SHA256, UnparsedPublicKey};
    use x509_cert::{Certificate, der::Decode};

    // Header and claims (`x5t#S256`, `aud`, `iss`, `sub`) are covered above in
    // `token_auth_handles_secret_rsa_cert_non_rsa_key_and_error_classification`.
    // Independently verify the raw PS256 signature (32-byte salt, MGF1-SHA256) produced by
    // `client_assertion` against the X.509 certificate's public key using `ring`.
    let pem = open_compliance_core::test_support::rsa_certificate_pem();
    let audience = token_endpoint(TEST_TENANT);
    let jwt = client_assertion(pem, TEST_CLIENT_ID, &audience).unwrap();

    let (signing_input, sig_b64) = jwt.rsplit_once('.').unwrap();
    let (header_b64, payload_b64) = signing_input.split_once('.').unwrap();
    assert!(!payload_b64.contains('.'), "JWT must have 3 segments");
    let header: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(header_b64).unwrap()).unwrap();
    assert_eq!(header["alg"], "PS256");

    let cert_begin = "-----BEGIN CERTIFICATE-----";
    let cert_end = "-----END CERTIFICATE-----";
    let start = pem.find(cert_begin).expect("certificate PEM header");
    let stop = pem[start..].find(cert_end).expect("certificate PEM footer");
    let cert_b64: String = pem[start + cert_begin.len()..start + stop]
        .lines()
        .flat_map(|line| line.trim().chars())
        .collect();
    let cert_der = STANDARD.decode(cert_b64).expect("valid certificate base64");
    let cert = Certificate::from_der(&cert_der).expect("valid X.509 certificate");
    let public_key_der = cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .raw_bytes();

    let sig_bytes = URL_SAFE_NO_PAD.decode(sig_b64).unwrap();
    let verifier = UnparsedPublicKey::new(&RSA_PSS_2048_8192_SHA256, public_key_der);
    verifier
        .verify(signing_input.as_bytes(), &sig_bytes)
        .expect("ring must verify PS256 signature against certificate public key");

    let mut tampered_sig = sig_bytes.clone();
    tampered_sig[0] ^= 0x01;
    assert!(
        verifier
            .verify(signing_input.as_bytes(), &tampered_sig)
            .is_err(),
        "ring must reject tampered PS256 signature"
    );

    let mut tampered_input = signing_input.as_bytes().to_vec();
    tampered_input[0] ^= 0x01;
    assert!(
        verifier.verify(&tampered_input, &sig_bytes).is_err(),
        "ring must reject tampered PS256 signing input"
    );
}

#[tokio::test]
async fn deployment_limit_bounds_microsoft_graph_responses() {
    let payload = json!({ "value": [{ "id": "rd-1", "padding": "x".repeat(512) }] });
    let (origin, _, task) =
        spawn_scripted(vec![Scripted::ok(payload.clone()), Scripted::ok(payload)]).await;
    let target_url = format!("{GRAPH}/identityProtection/riskDetections");
    let graph = Graph::new(http_client().unwrap(), "synthetic-test-token".to_owned())
        .with_graph_origin(&origin)
        .with_backoff_unit(Duration::from_millis(5))
        .with_deadline(Instant::now() + Duration::from_secs(5));

    // Unset leaves Microsoft Graph uncapped so the >512 byte body succeeds.
    open_compliance_core::connector_response_limit::with_limit_for_tests(None, async {
        let body = graph.get(target_url.clone()).await.unwrap();
        assert_eq!(body["value"][0]["id"], "rd-1");
    })
    .await;

    // Setting a 128-byte deployment limit ends the Graph read with ResponseTooLarge.
    open_compliance_core::connector_response_limit::with_limit_for_tests(Some(128), async {
        assert_eq!(
            graph.get(target_url).await,
            Err(SourceError::ResponseTooLarge)
        );
    })
    .await;

    task.abort();
}
