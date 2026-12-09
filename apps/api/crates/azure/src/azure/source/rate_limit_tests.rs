use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener as StdTcpListener,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
        mpsc,
    },
    time::Duration,
};

use axum::{
    body::Bytes,
    extract::State,
    handler::Handler,
    http::{HeaderMap, Method, StatusCode as AxumStatusCode, Uri, header as axum_header},
    response::{IntoResponse, Response},
};
use chrono::{DateTime, Utc};
use open_compliance_google_workspace::BACKOFF_DOUBLINGS;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::{net::TcpListener, task::JoinHandle, time::Instant};

use super::{
    Arm, Fetch, GRAPH, RESOURCE_GRAPH_API, RESOURCE_MANAGER, SourceError, classify_graph,
    resolve_url, retry_after,
};
use crate::{
    azure::{
        Parameters,
        auth::AuthError,
        collect,
        rules::{self, EssentialEightSettings, critical},
        schedule,
    },
    connector_contract::{CoverageReason, CoverageState, Outcome},
};

const TENANT: &str = "2b7e9c41-5d3a-4f68-b0c2-71a9e8d4f356";
const SUBSCRIPTION: &str = "11111111-1111-4111-8111-111111111111";
const OWNER_ROLE: &str = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635";
const USER_1: &str = "aaaa1111-1111-4111-8111-111111111111";
const USER_2: &str = "bbbb2222-2222-4222-8222-222222222222";
const USER_3: &str = "cccc3333-3333-4333-8333-333333333333";

#[derive(Clone)]
struct ScriptedResponse {
    status: AxumStatusCode,
    retry_after: Option<axum_header::HeaderValue>,
    delay: Option<Duration>,
    body: Value,
}

impl ScriptedResponse {
    fn ok(body: Value) -> Self {
        Self {
            status: AxumStatusCode::OK,
            retry_after: None,
            delay: None,
            body,
        }
    }

    fn too_many_requests(retry_after: Option<&str>) -> Self {
        Self {
            status: AxumStatusCode::TOO_MANY_REQUESTS,
            retry_after: retry_after.map(|val| val.parse().unwrap()),
            delay: None,
            body: json!({ "error": { "code": "TooManyRequests" } }),
        }
    }
}

#[derive(Clone, Debug)]
struct RecordedRequest {
    method: String,
    path_and_query: String,
    authorization: Option<String>,
    body: String,
}

struct TestServer {
    origin: String,
    hits: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
    task: JoinHandle<()>,
}

impl TestServer {
    fn hit_count(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    fn recorded(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone)]
struct ScriptedState {
    responses: Arc<Vec<ScriptedResponse>>,
    hits: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<RecordedRequest>>>,
}

async fn handle_scripted(
    State(state): State<ScriptedState>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let index = state.hits.fetch_add(1, Ordering::SeqCst);
    let path_and_query = uri
        .path_and_query()
        .map_or_else(|| uri.path().to_owned(), |pq| pq.as_str().to_owned());
    let authorization = headers
        .get(axum_header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    state.requests.lock().unwrap().push(RecordedRequest {
        method: method.as_str().to_owned(),
        path_and_query,
        authorization,
        body: String::from_utf8_lossy(&body).into_owned(),
    });
    let scripted = state
        .responses
        .get(index)
        .or_else(|| state.responses.last())
        .cloned()
        .unwrap();
    if let Some(delay) = scripted.delay {
        tokio::time::sleep(delay).await;
    }
    let mut response = (scripted.status, axum::Json(scripted.body)).into_response();
    if let Some(value) = scripted.retry_after {
        response
            .headers_mut()
            .insert(axum_header::RETRY_AFTER, value);
    }
    response
}

async fn start_scripted_server(responses: Vec<ScriptedResponse>) -> TestServer {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let hits = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(Mutex::new(Vec::new()));
    let state = ScriptedState {
        responses: Arc::new(responses),
        hits: hits.clone(),
        requests: requests.clone(),
    };
    let app = handle_scripted.with_state(state);
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service()).await;
    });
    TestServer {
        origin,
        hits,
        requests,
        task,
    }
}

fn test_client() -> reqwest::Client {
    schedule::client().unwrap()
}

fn arm_sub_url() -> String {
    format!(
        "{RESOURCE_MANAGER}/subscriptions/{SUBSCRIPTION}?api-version={}",
        collect::SUBSCRIPTIONS_API
    )
}

#[test]
fn retry_after_parses_delay_seconds_http_dates_overflow_and_invalid() {
    let fixed_now = DateTime::parse_from_rfc3339("2026-12-08T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);

    assert_eq!(retry_after("0", fixed_now), Some(Duration::ZERO));
    assert_eq!(retry_after("5", fixed_now), Some(Duration::from_secs(5)));
    assert_eq!(
        retry_after("  42 \t", fixed_now),
        Some(Duration::from_secs(42))
    );
    assert_eq!(
        retry_after(&u64::MAX.to_string(), fixed_now),
        Some(Duration::from_secs(u64::MAX))
    );
    // Overflowing ASCII digits saturate to Duration::MAX (never None) so deadline checks reject
    // them immediately instead of falling back to short backoff.
    assert_eq!(
        retry_after("18446744073709551616", fixed_now),
        Some(Duration::MAX)
    );
    assert_eq!(
        retry_after("99999999999999999999999999999", fixed_now),
        Some(Duration::MAX)
    );

    // IMF-fixdate (future, equal, past)
    assert_eq!(
        retry_after("Tue, 08 Dec 2026 10:00:07 GMT", fixed_now),
        Some(Duration::from_secs(7))
    );
    assert_eq!(
        retry_after("Tue, 08 Dec 2026 10:00:00 GMT", fixed_now),
        Some(Duration::ZERO)
    );
    assert_eq!(
        retry_after("Tue, 08 Dec 2026 09:59:00 GMT", fixed_now),
        Some(Duration::ZERO)
    );

    // ANSI C asctime() (single-digit space-padded day, double-digit day, and past)
    assert_eq!(
        retry_after("Tue Dec  8 10:00:12 2026", fixed_now),
        Some(Duration::from_secs(12))
    );
    let dec_18 = DateTime::parse_from_rfc3339("2026-12-18T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(
        retry_after("Fri Dec 18 10:00:20 2026", dec_18),
        Some(Duration::from_secs(20))
    );
    assert_eq!(
        retry_after("Tue Dec  8 09:59:50 2026", fixed_now),
        Some(Duration::ZERO)
    );

    // Obsolete RFC 850: 50-year sliding window resolves years before validating leap days and
    // weekdays, handling 2070..=2076, past years, invalid weekdays, and century rollover.
    assert_eq!(
        retry_after("Tuesday, 08-Dec-26 10:00:15 GMT", fixed_now),
        Some(Duration::from_secs(15))
    );
    assert_eq!(
        retry_after("Sunday, 06-Nov-94 08:49:37 GMT", fixed_now),
        Some(Duration::ZERO)
    );
    let rfc850_2070 = retry_after("Monday, 08-Dec-70 10:00:00 GMT", fixed_now);
    assert!(
        rfc850_2070.is_some_and(|wait| wait > Duration::from_secs(40 * 365 * 86_400)),
        "expected 2070-12-08 (~44 years ahead), got {rfc850_2070:?}"
    );
    let rfc850_leap_2076 = retry_after("Saturday, 29-Feb-76 10:00:00 GMT", fixed_now);
    assert!(
        rfc850_leap_2076.is_some_and(|wait| wait > Duration::from_secs(49 * 365 * 86_400)),
        "expected 2076-02-29 (~49.2 years ahead), got {rfc850_leap_2076:?}"
    );
    assert_eq!(
        retry_after("Tuesday, 08-Dec-70 10:00:00 GMT", fixed_now),
        None
    );
    assert_eq!(
        retry_after("Thursday, 08-Dec-77 10:00:00 GMT", fixed_now),
        Some(Duration::ZERO)
    );
    let end_2099 = DateTime::parse_from_rfc3339("2099-12-31T23:59:55Z")
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(
        retry_after("Friday, 01-Jan-00 00:00:05 GMT", end_2099),
        Some(Duration::from_secs(10))
    );

    // Invalid headers
    for invalid in ["", "   ", "-1", "+5", "12.5", "abc", "not-a-valid-header"] {
        assert_eq!(
            retry_after(invalid, fixed_now),
            None,
            "expected None for invalid Retry-After {invalid:?}"
        );
    }
}

#[test]
fn classify_graph_keeps_unknown_forbidden_codes_unavailable() {
    // Unknown 403 error code stays Unavailable and never claims PermissionDenied.
    assert_eq!(
        classify_graph(
            StatusCode::FORBIDDEN,
            &json!({ "error": { "code": "UnknownGatewayPolicy" } })
        ),
        SourceError::Unavailable
    );

    // Missing or blank error code on 403 still classifies as PermissionDenied.
    assert_eq!(
        classify_graph(StatusCode::FORBIDDEN, &Value::Null),
        SourceError::PermissionDenied
    );
    assert_eq!(
        classify_graph(
            StatusCode::FORBIDDEN,
            &json!({ "error": { "code": "   " } })
        ),
        SourceError::PermissionDenied
    );

    // Documented permission-denied codes still classify as PermissionDenied.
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
            classify_graph(StatusCode::FORBIDDEN, &json!({ "error": { "code": code } })),
            SourceError::PermissionDenied,
            "403 {code}"
        );
    }

    // Token and throttling codes on 403 keep precedence over FORBIDDEN.
    assert_eq!(
        classify_graph(
            StatusCode::FORBIDDEN,
            &json!({ "error": { "code": "InvalidAuthenticationToken" } })
        ),
        SourceError::CredentialExpired
    );
    assert_eq!(
        classify_graph(
            StatusCode::FORBIDDEN,
            &json!({ "error": { "code": "TooManyRequests" } })
        ),
        SourceError::RateLimited
    );
    assert_eq!(
        classify_graph(
            StatusCode::FORBIDDEN,
            &json!({ "error": { "code": "ActivityLimitReached" } })
        ),
        SourceError::RateLimited
    );
}

#[test]
fn resolve_url_preserves_host_isolation_in_production_and_test_overrides() {
    assert_eq!(
        resolve_url(
            "https://management.azure.com/subscriptions/s1",
            RESOURCE_MANAGER,
            None
        ),
        Ok("https://management.azure.com/subscriptions/s1".to_owned())
    );
    assert_eq!(
        resolve_url(RESOURCE_MANAGER, RESOURCE_MANAGER, None),
        Err(SourceError::Unavailable)
    );
    assert_eq!(
        resolve_url(
            "https://graph.microsoft.com/v1.0/users/u1",
            RESOURCE_MANAGER,
            None
        ),
        Err(SourceError::Unavailable)
    );
    assert_eq!(
        resolve_url(
            "https://management.azure.com/subscriptions/s1",
            RESOURCE_MANAGER,
            Some("http://127.0.0.1:41000")
        ),
        Ok("http://127.0.0.1:41000/subscriptions/s1".to_owned())
    );
    assert_eq!(
        resolve_url(
            "http://127.0.0.1:41000/subscriptions/s1?page=2",
            RESOURCE_MANAGER,
            Some("http://127.0.0.1:41000")
        ),
        Ok("http://127.0.0.1:41000/subscriptions/s1?page=2".to_owned())
    );
    assert_eq!(
        resolve_url(
            "http://127.0.0.1:410000/subscriptions/s1",
            RESOURCE_MANAGER,
            Some("http://127.0.0.1:41000")
        ),
        Err(SourceError::Unavailable)
    );
    assert_eq!(
        resolve_url(
            "https://graph.microsoft.com/v1.0/users/u1",
            RESOURCE_MANAGER,
            Some("http://127.0.0.1:41000")
        ),
        Err(SourceError::Unavailable)
    );
    assert_eq!(
        resolve_url("/subscriptions/s1", RESOURCE_MANAGER, Some("")),
        Err(SourceError::Unavailable)
    );
    assert_eq!(
        resolve_url(
            "https://management.azure.com.evil.com/subscriptions/s1",
            RESOURCE_MANAGER,
            None
        ),
        Err(SourceError::Unavailable)
    );
    assert_eq!(
        resolve_url(
            "https://graph.microsoft.com/v1.0.evil.com/users",
            GRAPH,
            None
        ),
        Err(SourceError::Unavailable)
    );
    assert_eq!(
        resolve_url(
            "https://graph.microsoft.com/v1.0@evil.com/users",
            GRAPH,
            None
        ),
        Err(SourceError::Unavailable)
    );
}

#[tokio::test]
async fn arm_get_honours_positive_retry_after_and_rejects_wait_past_deadline() {
    // 1. Retry-After: 1 within a 5s deadline waits ~1s (not 5ms backoff) and succeeds.
    let server = start_scripted_server(vec![
        ScriptedResponse::too_many_requests(Some("1")),
        ScriptedResponse::ok(json!({ "value": [{ "id": "ok" }] })),
    ])
    .await;
    let started = Instant::now();
    let arm = Arm::new(test_client(), "arm-tok".to_owned())
        .with_arm_origin(&server.origin)
        .with_backoff_unit(Duration::from_millis(5))
        .with_deadline(Instant::now() + Duration::from_secs(5));
    let body = arm.get(arm_sub_url()).await.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(body, json!({ "value": [{ "id": "ok" }] }));
    assert_eq!(server.hit_count(), 2);
    assert!(
        elapsed >= Duration::from_millis(800),
        "expected Arm::get to honour Retry-After: 1, elapsed was {elapsed:?}"
    );
    let recorded = server.recorded();
    assert_eq!(recorded.len(), 2);
    for req in &recorded {
        assert_eq!(req.method, "GET");
        assert_eq!(
            req.path_and_query,
            format!(
                "/subscriptions/{SUBSCRIPTION}?api-version={}",
                collect::SUBSCRIPTIONS_API
            )
        );
        assert_eq!(req.authorization.as_deref(), Some("Bearer arm-tok"));
    }

    // 2. Retry-After: 2 against a 1s deadline stops immediately after 1 attempt.
    let server = start_scripted_server(vec![
        ScriptedResponse::too_many_requests(Some("2")),
        ScriptedResponse::ok(json!({ "value": [] })),
    ])
    .await;
    let started = Instant::now();
    let arm = Arm::new(test_client(), "arm-tok".to_owned())
        .with_arm_origin(&server.origin)
        .with_backoff_unit(Duration::from_millis(5))
        .with_deadline(Instant::now() + Duration::from_secs(1));
    assert_eq!(arm.get(arm_sub_url()).await, Err(SourceError::RateLimited));
    assert_eq!(server.hit_count(), 1);
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "Retry-After past deadline must fail immediately"
    );

    // 3. Retry-After: 3600 and overflowing Retry-After digits both fail immediately after 1 attempt.
    for header_val in ["3600", "99999999999999999999999999999"] {
        let server = start_scripted_server(vec![
            ScriptedResponse::too_many_requests(Some(header_val)),
            ScriptedResponse::ok(json!({ "value": [] })),
        ])
        .await;
        let started = Instant::now();
        let arm = Arm::new(test_client(), "arm-tok".to_owned())
            .with_arm_origin(&server.origin)
            .with_backoff_unit(Duration::from_millis(5))
            .with_deadline(Instant::now() + Duration::from_secs(5));
        assert_eq!(
            arm.get(arm_sub_url()).await,
            Err(SourceError::RateLimited),
            "header {header_val} must fail past deadline"
        );
        assert_eq!(server.hit_count(), 1);
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}

#[tokio::test]
async fn graph_get_honours_future_http_date_retry_after_and_rejects_past_deadline() {
    let fixed_now = DateTime::parse_from_rfc3339("2026-12-08T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let future_date = "Tue, 08 Dec 2026 10:00:01 GMT";
    let server = start_scripted_server(vec![
        ScriptedResponse::too_many_requests(Some(future_date)),
        ScriptedResponse::ok(json!({ "id": USER_1, "userType": "Member" })),
    ])
    .await;
    let arm = Arm::with_graph(
        test_client(),
        "arm-tok".to_owned(),
        Ok("graph-tok".to_owned()),
    )
    .with_graph_origin(&server.origin)
    .with_backoff_unit(Duration::from_millis(5))
    .with_now(fixed_now)
    .with_deadline(Instant::now() + Duration::from_secs(5));
    let started = Instant::now();
    let body = arm
        .get_graph(collect::graph_user_url(USER_1))
        .await
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(body["id"], USER_1);
    assert_eq!(server.hit_count(), 2);
    assert!(
        elapsed >= Duration::from_millis(800),
        "expected Arm::get_graph to honour HTTP-date Retry-After, elapsed was {elapsed:?}"
    );
    let recorded = server.recorded();
    assert_eq!(recorded.len(), 2);
    for req in &recorded {
        assert_eq!(req.method, "GET");
        assert!(req.path_and_query.starts_with(&format!("/users/{USER_1}?")));
        assert_eq!(req.authorization.as_deref(), Some("Bearer graph-tok"));
    }

    // Retry-After: 3600 and far-future HTTP-date fail immediately after 1 attempt.
    let far_date = "Tue, 08 Dec 2026 11:00:00 GMT";
    for header_val in ["3600", far_date] {
        let server = start_scripted_server(vec![
            ScriptedResponse::too_many_requests(Some(header_val)),
            ScriptedResponse::ok(json!({ "id": USER_1 })),
        ])
        .await;
        let arm = Arm::with_graph(
            test_client(),
            "arm-tok".to_owned(),
            Ok("graph-tok".to_owned()),
        )
        .with_graph_origin(&server.origin)
        .with_backoff_unit(Duration::from_millis(5))
        .with_now(fixed_now)
        .with_deadline(Instant::now() + Duration::from_secs(5));
        let started = Instant::now();
        assert_eq!(
            arm.get_graph(collect::graph_user_url(USER_1)).await,
            Err(SourceError::RateLimited)
        );
        assert_eq!(server.hit_count(), 1);
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}

#[tokio::test]
async fn zero_past_and_invalid_retry_after_fall_back_to_backoff_unit() {
    let fixed_now = DateTime::parse_from_rfc3339("2026-12-08T10:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    for header_val in [
        Some("0"),
        Some("Mon, 01 Jan 2024 00:00:00 GMT"),
        Some("not-a-valid-header"),
        None,
    ] {
        let server = start_scripted_server(vec![
            ScriptedResponse::too_many_requests(header_val),
            ScriptedResponse::ok(json!({ "ok": true })),
        ])
        .await;
        let arm = Arm::new(test_client(), "arm-tok".to_owned())
            .with_arm_origin(&server.origin)
            .with_backoff_unit(Duration::from_millis(15))
            .with_now(fixed_now)
            .with_deadline(Instant::now() + Duration::from_secs(5));
        let started = Instant::now();
        let body = arm.get(arm_sub_url()).await.unwrap();
        let elapsed = started.elapsed();
        assert_eq!(body, json!({ "ok": true }));
        assert_eq!(server.hit_count(), 2);
        assert!(
            elapsed >= Duration::from_millis(10),
            "expected Retry-After={header_val:?} to fall back to 15ms backoff_unit, elapsed={elapsed:?}"
        );
    }

    // Non-UTF8 Retry-After header bytes also fall back cleanly to backoff_unit.
    let non_utf8 = axum_header::HeaderValue::from_bytes(b"\xff\xfe").unwrap();
    let server = start_scripted_server(vec![
        ScriptedResponse {
            status: AxumStatusCode::TOO_MANY_REQUESTS,
            retry_after: Some(non_utf8),
            delay: None,
            body: json!({ "error": { "code": "TooManyRequests" } }),
        },
        ScriptedResponse::ok(json!({ "ok": true })),
    ])
    .await;
    let started = Instant::now();
    let arm = Arm::new(test_client(), "arm-tok".to_owned())
        .with_arm_origin(&server.origin)
        .with_backoff_unit(Duration::from_millis(15))
        .with_deadline(Instant::now() + Duration::from_secs(5));
    let body = arm.get(arm_sub_url()).await.unwrap();
    let elapsed = started.elapsed();
    assert_eq!(body, json!({ "ok": true }));
    assert_eq!(server.hit_count(), 2);
    assert!(
        elapsed >= Duration::from_millis(10),
        "expected non-UTF8 Retry-After to fall back to 15ms backoff_unit, elapsed={elapsed:?}"
    );
}

#[tokio::test]
async fn resource_graph_post_retries_429_and_stops_when_retry_after_exceeds_deadline() {
    let query_body = json!({
        "subscriptions": [SUBSCRIPTION],
        "query": "patchassessmentresources | project id"
    });

    // 1. Transient 429 followed by 200 OK recovers and re-sends the exact JSON body.
    let server = start_scripted_server(vec![
        ScriptedResponse::too_many_requests(None),
        ScriptedResponse::ok(json!({ "data": [{ "id": "patch-1" }] })),
    ])
    .await;
    let arm = Arm::new(test_client(), "arm-tok".to_owned())
        .with_arm_origin(&server.origin)
        .with_backoff_unit(Duration::from_millis(5))
        .with_deadline(Instant::now() + Duration::from_secs(5));
    let reply = arm.post_resource_graph(query_body.clone()).await.unwrap();
    assert_eq!(reply, json!({ "data": [{ "id": "patch-1" }] }));
    assert_eq!(server.hit_count(), 2);
    let recorded = server.recorded();
    assert_eq!(recorded.len(), 2);
    for req in &recorded {
        assert_eq!(req.method, "POST");
        assert_eq!(
            req.path_and_query,
            format!(
                "/providers/Microsoft.ResourceGraph/resources?api-version={RESOURCE_GRAPH_API}"
            )
        );
        assert_eq!(req.authorization.as_deref(), Some("Bearer arm-tok"));
        let parsed: Value = serde_json::from_str(&req.body).unwrap();
        assert_eq!(parsed, query_body);
    }

    // 2. Retry-After exceeding deadline fails immediately after 1 attempt.
    let server = start_scripted_server(vec![
        ScriptedResponse::too_many_requests(Some("3600")),
        ScriptedResponse::ok(json!({ "data": [] })),
    ])
    .await;
    let started = Instant::now();
    let arm = Arm::new(test_client(), "arm-tok".to_owned())
        .with_arm_origin(&server.origin)
        .with_backoff_unit(Duration::from_millis(5))
        .with_deadline(Instant::now() + Duration::from_secs(5));
    assert_eq!(
        arm.post_resource_graph(query_body).await,
        Err(SourceError::RateLimited)
    );
    assert_eq!(server.hit_count(), 1);
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn graph_get_retries_429_without_retry_after_and_isolates_host_before_token() {
    let server = start_scripted_server(vec![
        ScriptedResponse::too_many_requests(None),
        ScriptedResponse::ok(json!({ "id": USER_2 })),
    ])
    .await;
    let arm = Arm::with_graph(
        test_client(),
        "arm-tok".to_owned(),
        Ok("graph-tok".to_owned()),
    )
    .with_graph_origin(&server.origin)
    .with_backoff_unit(Duration::from_millis(5))
    .with_deadline(Instant::now() + Duration::from_secs(5));
    let body = arm
        .get_graph(collect::graph_user_url(USER_2))
        .await
        .unwrap();
    assert_eq!(body, json!({ "id": USER_2 }));
    assert_eq!(server.hit_count(), 2);

    // Host isolation runs strictly before token inspection and deadline checks even with an
    // override configured.
    let expired = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .unwrap_or_else(Instant::now);
    let refused_arm = Arm::with_graph(test_client(), "arm-tok".to_owned(), Err(AuthError::Refused))
        .with_graph_origin(&server.origin)
        .with_deadline(expired);
    assert_eq!(
        refused_arm.get_graph(arm_sub_url()).await,
        Err(SourceError::Unavailable)
    );
    assert_eq!(
        refused_arm.get_graph(GRAPH.to_owned()).await,
        Err(SourceError::Unavailable)
    );
    assert_eq!(server.hit_count(), 2);
}

#[tokio::test]
async fn consecutive_429s_stop_at_backoff_doublings_bound_and_preserve_rate_limited_on_deadline() {
    // 1. Retry bound: BACKOFF_DOUBLINGS + 2 consecutive 429s stop with RateLimited.
    let server = start_scripted_server(vec![ScriptedResponse::too_many_requests(None)]).await;
    let arm = Arm::new(test_client(), "arm-tok".to_owned())
        .with_arm_origin(&server.origin)
        .with_backoff_unit(Duration::from_millis(5))
        .with_deadline(Instant::now() + Duration::from_secs(5));
    assert_eq!(arm.get(arm_sub_url()).await, Err(SourceError::RateLimited));
    assert_eq!(server.hit_count(), BACKOFF_DOUBLINGS as usize + 2);

    // 2. If a 429 was already observed and the subsequent attempt times out at the deadline,
    // the error remains RateLimited rather than downgrading to Unavailable.
    let server = start_scripted_server(vec![
        ScriptedResponse::too_many_requests(None),
        ScriptedResponse {
            status: AxumStatusCode::OK,
            retry_after: None,
            delay: Some(Duration::from_secs(2)),
            body: json!({ "value": [] }),
        },
    ])
    .await;
    let arm = Arm::new(test_client(), "arm-tok".to_owned())
        .with_arm_origin(&server.origin)
        .with_backoff_unit(Duration::from_millis(5))
        .with_deadline(Instant::now() + Duration::from_millis(400));
    assert_eq!(arm.get(arm_sub_url()).await, Err(SourceError::RateLimited));
    assert_eq!(server.hit_count(), 2);
}

#[tokio::test]
async fn renew_deadline_extends_elapsed_arm_deadline() {
    let server = start_scripted_server(vec![ScriptedResponse::ok(json!({ "value": [] }))]).await;
    let expired = Instant::now()
        .checked_sub(Duration::from_millis(1))
        .unwrap_or_else(Instant::now);
    let arm = Arm::new(test_client(), "arm-tok".to_owned())
        .with_arm_origin(&server.origin)
        .with_deadline(expired);

    assert_eq!(arm.get(arm_sub_url()).await, Err(SourceError::Unavailable));
    assert_eq!(server.hit_count(), 0);

    arm.renew_deadline();

    let body = arm.get(arm_sub_url()).await.unwrap();
    assert_eq!(body, json!({ "value": [] }));
    assert_eq!(server.hit_count(), 1);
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

#[tokio::test]
async fn truncated_graph_error_bodies_return_unavailable_and_slow_body_preserves_rate_limited() {
    let reply_403 = concat!(
        "HTTP/1.1 403 Forbidden\r\n",
        "Content-Type: application/json\r\n",
        "Content-Length: 100\r\n",
        "Connection: close\r\n\r\n",
        "{\"error\":{\"code\":\"InvalidAuthenticationToken\""
    );
    let (origin, handle) = spawn_raw_http_once(reply_403);
    let arm = Arm::with_graph(
        test_client(),
        "arm-tok".to_owned(),
        Ok("graph-tok".to_owned()),
    )
    .with_graph_origin(&origin)
    .with_deadline(Instant::now() + Duration::from_secs(5));
    let err = arm.get_graph(collect::graph_user_url(USER_1)).await;
    handle.join().unwrap();
    assert_eq!(err, Err(SourceError::Unavailable));

    let reply_404 = concat!(
        "HTTP/1.1 404 Not Found\r\n",
        "Content-Type: application/json\r\n",
        "Content-Length: 100\r\n",
        "Connection: close\r\n\r\n",
        "{\"error\":{\"code\":\"Authorization_RequestDenied\""
    );
    let (origin, handle) = spawn_raw_http_once(reply_404);
    let arm = Arm::with_graph(
        test_client(),
        "arm-tok".to_owned(),
        Ok("graph-tok".to_owned()),
    )
    .with_graph_origin(&origin)
    .with_deadline(Instant::now() + Duration::from_secs(5));
    let err = arm.get_graph(collect::graph_user_url(USER_1)).await;
    handle.join().unwrap();
    assert_eq!(err, Err(SourceError::Unavailable));

    // 429 followed by headers arriving immediately but body stalling past deadline still
    // returns RateLimited rather than Unavailable.
    let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let (done_tx, done_rx) = mpsc::channel::<()>();
    let handle = std::thread::spawn(move || {
        let (mut first, _) = listener.accept().unwrap();
        let _ = first.set_read_timeout(Some(Duration::from_secs(5)));
        read_http_headers(&mut first);
        let reply_429 = concat!(
            "HTTP/1.1 429 Too Many Requests\r\n",
            "Content-Type: application/json\r\n",
            "Content-Length: 2\r\n",
            "Connection: close\r\n\r\n",
            "{}"
        );
        let _ = first.write_all(reply_429.as_bytes());
        let _ = first.flush();
        drop(first);

        let (mut second, _) = listener.accept().unwrap();
        let _ = second.set_read_timeout(Some(Duration::from_secs(5)));
        read_http_headers(&mut second);
        let partial_200 = concat!(
            "HTTP/1.1 200 OK\r\n",
            "Content-Type: application/json\r\n",
            "Content-Length: 100\r\n",
            "Connection: close\r\n\r\n",
            "{\"partial\":"
        );
        let _ = second.write_all(partial_200.as_bytes());
        let _ = second.flush();
        let _ = done_rx.recv_timeout(Duration::from_secs(3));
    });
    let arm = Arm::new(test_client(), "arm-tok".to_owned())
        .with_arm_origin(&origin)
        .with_backoff_unit(Duration::from_millis(5))
        .with_deadline(Instant::now() + Duration::from_millis(400));
    let err = arm.get(arm_sub_url()).await;
    drop(done_tx);
    handle.join().unwrap();
    assert_eq!(err, Err(SourceError::RateLimited));
}

#[tokio::test]
async fn non_json_and_close_delimited_truncated_graph_error_bodies_return_unavailable() {
    // Valid-framed HTML 403 proxy/WAF response must return Unavailable, not PermissionDenied.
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
    let arm = Arm::with_graph(
        test_client(),
        "arm-tok".to_owned(),
        Ok("graph-tok".to_owned()),
    )
    .with_graph_origin(&origin)
    .with_deadline(Instant::now() + Duration::from_secs(5));
    let err = arm.get_graph(collect::graph_users_probe_url()).await;
    handle.join().unwrap();
    assert_eq!(err, Err(SourceError::Unavailable));

    // Close-delimited (no Content-Length or Transfer-Encoding) truncated JSON 403 must return
    // Unavailable, not PermissionDenied.
    let close_delimited_403 = concat!(
        "HTTP/1.1 403 Forbidden\r\n",
        "Content-Type: application/json\r\n",
        "Connection: close\r\n\r\n",
        "{\"error\":{\"code\":\"InvalidAuthenticationToken\""
    );
    let (origin, handle) = spawn_raw_http_once(close_delimited_403);
    let arm = Arm::with_graph(
        test_client(),
        "arm-tok".to_owned(),
        Ok("graph-tok".to_owned()),
    )
    .with_graph_origin(&origin)
    .with_deadline(Instant::now() + Duration::from_secs(5));
    let err = arm.get_graph(collect::graph_users_probe_url()).await;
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
    let arm = Arm::with_graph(
        test_client(),
        "arm-tok".to_owned(),
        Ok("graph-tok".to_owned()),
    )
    .with_graph_origin(&origin)
    .with_deadline(Instant::now() + Duration::from_secs(5));
    let err = arm.get_graph(collect::graph_user_url(USER_1)).await;
    handle.join().unwrap();
    assert_eq!(err, Err(SourceError::Unavailable));

    // Empty and whitespace-only 403 bodies preserve existing PermissionDenied classification.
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
        let arm = Arm::with_graph(
            test_client(),
            "arm-tok".to_owned(),
            Ok("graph-tok".to_owned()),
        )
        .with_graph_origin(&origin)
        .with_deadline(Instant::now() + Duration::from_secs(5));
        let err = arm.get_graph(collect::graph_users_probe_url()).await;
        handle.join().unwrap();
        assert_eq!(err, Err(SourceError::PermissionDenied));
    }
}

#[derive(Clone)]
struct FakeArmState {
    origin: String,
    page2_hits: Arc<AtomicUsize>,
    rg_hits: Arc<AtomicUsize>,
}

fn role_assignment_json(name: &str, principal_id: &str) -> Value {
    json!({
        "id": format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleAssignments/{name}"),
        "name": name,
        "properties": {
            "principalId": principal_id,
            "principalType": "User",
            "roleDefinitionId": format!(
                "/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization/roleDefinitions/{OWNER_ROLE}"
            ),
            "scope": format!("/subscriptions/{SUBSCRIPTION}")
        }
    })
}

async fn handle_fake_arm(State(state): State<FakeArmState>, method: Method, uri: Uri) -> Response {
    let path = uri.path();
    let query = uri.query().unwrap_or_default();
    let auth_prefix = format!("/subscriptions/{SUBSCRIPTION}/providers/Microsoft.Authorization");

    if method == Method::POST && path == "/providers/Microsoft.ResourceGraph/resources" {
        if state.rg_hits.fetch_add(1, Ordering::SeqCst) == 0 {
            return (
                AxumStatusCode::TOO_MANY_REQUESTS,
                axum::Json(json!({ "error": { "code": "TooManyRequests" } })),
            )
                .into_response();
        }
        return (AxumStatusCode::OK, axum::Json(json!({ "data": [] }))).into_response();
    }

    if path == format!("/subscriptions/{SUBSCRIPTION}") {
        return (
            AxumStatusCode::OK,
            axum::Json(json!({
                "subscriptionId": SUBSCRIPTION,
                "displayName": "Northwind",
                "tenantId": TENANT,
                "state": "Enabled"
            })),
        )
            .into_response();
    }

    if path == format!("{auth_prefix}/roleDefinitions") {
        return (
            AxumStatusCode::OK,
            axum::Json(json!({
                "value": [{
                    "id": format!("{auth_prefix}/roleDefinitions/{OWNER_ROLE}"),
                    "name": OWNER_ROLE,
                    "properties": { "roleName": "Owner", "type": "BuiltInRole" }
                }]
            })),
        )
            .into_response();
    }

    if path == format!("{auth_prefix}/roleAssignments") {
        if query.contains("atScope") {
            return (
                AxumStatusCode::OK,
                axum::Json(json!({
                    "value": [
                        role_assignment_json("ra-1", USER_1),
                        role_assignment_json("ra-2", USER_2),
                        role_assignment_json("ra-3", USER_3)
                    ]
                })),
            )
                .into_response();
        }
        if query.contains("page=2") {
            if state.page2_hits.fetch_add(1, Ordering::SeqCst) == 0 {
                return (
                    AxumStatusCode::TOO_MANY_REQUESTS,
                    axum::Json(json!({ "error": { "code": "TooManyRequests" } })),
                )
                    .into_response();
            }
            return (
                AxumStatusCode::OK,
                axum::Json(json!({
                    "value": [
                        role_assignment_json("ra-2", USER_2),
                        role_assignment_json("ra-3", USER_3)
                    ]
                })),
            )
                .into_response();
        }
        let next_link = format!(
            "{}{auth_prefix}/roleAssignments?api-version={}&page=2",
            state.origin,
            collect::PERMISSIONS_API
        );
        return (
            AxumStatusCode::OK,
            axum::Json(json!({
                "value": [role_assignment_json("ra-1", USER_1)],
                "nextLink": next_link
            })),
        )
            .into_response();
    }

    (AxumStatusCode::OK, axum::Json(json!({ "value": [] }))).into_response()
}

#[derive(Clone)]
struct FakeGraphState {
    user2_hits: Arc<AtomicUsize>,
    requested_paths: Arc<Mutex<Vec<String>>>,
    user2_retry_after: Option<String>,
}

async fn handle_fake_graph(State(state): State<FakeGraphState>, uri: Uri) -> Response {
    let path = uri.path().to_owned();
    state.requested_paths.lock().unwrap().push(path.clone());

    let user_response = |id: &str, upn: &str| {
        (
            AxumStatusCode::OK,
            axum::Json(json!({
                "id": id,
                "userPrincipalName": upn,
                "userType": "Member",
                "accountEnabled": true
            })),
        )
            .into_response()
    };

    if path == format!("/users/{USER_1}") {
        return user_response(USER_1, "alice@northwind.example");
    }
    if path == format!("/users/{USER_2}") {
        if state.user2_hits.fetch_add(1, Ordering::SeqCst) == 0 {
            let mut response = (
                AxumStatusCode::TOO_MANY_REQUESTS,
                axum::Json(json!({ "error": { "code": "TooManyRequests" } })),
            )
                .into_response();
            if let Some(value) = &state.user2_retry_after {
                response
                    .headers_mut()
                    .insert(axum_header::RETRY_AFTER, value.parse().unwrap());
            }
            return response;
        }
        return user_response(USER_2, "bob@northwind.example");
    }
    if path == format!("/users/{USER_3}") {
        return user_response(USER_3, "carol@northwind.example");
    }
    (
        AxumStatusCode::NOT_FOUND,
        axum::Json(json!({ "error": { "code": "Request_ResourceNotFound" } })),
    )
        .into_response()
}

async fn start_fake_arm_server() -> (String, Arc<AtomicUsize>, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let page2_hits = Arc::new(AtomicUsize::new(0));
    let rg_hits = Arc::new(AtomicUsize::new(0));
    let state = FakeArmState {
        origin: origin.clone(),
        page2_hits: page2_hits.clone(),
        rg_hits: rg_hits.clone(),
    };
    let app = handle_fake_arm.with_state(state);
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service()).await;
    });
    (origin, page2_hits, rg_hits, task)
}

async fn start_fake_graph_server(
    user2_retry_after: Option<&str>,
) -> (String, Arc<Mutex<Vec<String>>>, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    let requested_paths = Arc::new(Mutex::new(Vec::new()));
    let state = FakeGraphState {
        user2_hits: Arc::new(AtomicUsize::new(0)),
        requested_paths: requested_paths.clone(),
        user2_retry_after: user2_retry_after.map(str::to_owned),
    };
    let app = handle_fake_graph.with_state(state);
    let task = tokio::spawn(async move {
        let _ = axum::serve(listener, app.into_make_service()).await;
    });
    (origin, requested_paths, task)
}

#[tokio::test]
async fn end_to_end_collection_survives_mid_run_429_and_aborts_on_unrecoverable_graph_429() {
    let now = Utc::now();

    // Part A: Transient 429s on ARM nextLink pagination, Resource Graph POST, and Graph USER_2
    // all recover within the deadline so USER_3 is read and RBAC checks pass completely.
    let (arm_origin, page2_hits, rg_hits, arm_task) = start_fake_arm_server().await;
    let (graph_origin, graph_paths, graph_task) = start_fake_graph_server(None).await;
    let arm = Arm::with_graph(
        test_client(),
        "arm-tok".to_owned(),
        Ok("graph-tok".to_owned()),
    )
    .with_arm_origin(&arm_origin)
    .with_graph_origin(&graph_origin)
    .with_backoff_unit(Duration::from_millis(5))
    .with_deadline(Instant::now() + Duration::from_secs(5));

    let snapshot = collect::snapshot(
        &arm,
        SUBSCRIPTION,
        TENANT,
        &EssentialEightSettings::defaults(),
        now,
    )
    .await;
    arm_task.abort();
    graph_task.abort();

    assert_eq!(snapshot.refusal, None);
    assert_eq!(page2_hits.load(Ordering::SeqCst), 2);
    assert_eq!(rg_hits.load(Ordering::SeqCst), 3);
    assert_eq!(snapshot.all_subscription_role_assignments.gap, None);
    assert_eq!(snapshot.all_subscription_role_assignments.items.len(), 3);
    assert_eq!(snapshot.patch_software_patches.gap, None);
    assert_eq!(snapshot.patch_assessment_results.gap, None);
    assert_eq!(snapshot.graph_users.len(), 3);
    for uid in [USER_1, USER_2, USER_3] {
        let user = snapshot
            .graph_users
            .get(uid)
            .and_then(|res| res.as_ref().ok())
            .unwrap_or_else(|| panic!("expected Graph user {uid} to succeed"));
        assert_eq!(user.account_enabled, Some(true));
    }
    assert_eq!(
        *graph_paths.lock().unwrap(),
        vec![
            format!("/users/{USER_1}"),
            format!("/users/{USER_2}"),
            format!("/users/{USER_2}"),
            format!("/users/{USER_3}"),
        ],
        "USER_2 must retry its transient 429 and USER_3 must still be fetched"
    );

    let checks = rules::results(
        "northwind",
        &snapshot,
        &Parameters::default(),
        &EssentialEightSettings::defaults(),
        now,
        now,
    );
    for rule in [
        critical::RBAC_NO_GUEST_OWNERS,
        critical::RBAC_NO_DISABLED_ACCOUNTS,
    ] {
        let check = checks
            .iter()
            .find(|result| result.collection().rule.id == rule.id)
            .unwrap();
        assert_eq!(check.outcome(), Outcome::Passed, "rule {}", rule.id);
        assert_eq!(
            check.collection().coverage.state(),
            CoverageState::Complete,
            "rule {}",
            rule.id
        );
    }

    // Part B: Unrecoverable Graph 429 (Retry-After past deadline) surfaces RateLimited on USER_2
    // and short-circuits USER_3 without sending a third Graph request.
    let (arm_origin, _page2_hits, _rg_hits, arm_task) = start_fake_arm_server().await;
    let (graph_origin, graph_paths, graph_task) = start_fake_graph_server(Some("3600")).await;
    let arm = Arm::with_graph(
        test_client(),
        "arm-tok".to_owned(),
        Ok("graph-tok".to_owned()),
    )
    .with_arm_origin(&arm_origin)
    .with_graph_origin(&graph_origin)
    .with_backoff_unit(Duration::from_millis(5))
    .with_deadline(Instant::now() + Duration::from_secs(5));

    let snapshot = collect::snapshot(
        &arm,
        SUBSCRIPTION,
        TENANT,
        &EssentialEightSettings::defaults(),
        now,
    )
    .await;
    arm_task.abort();
    graph_task.abort();

    assert!(matches!(snapshot.graph_users.get(USER_1), Some(Ok(_))));
    assert_eq!(
        snapshot.graph_users.get(USER_2),
        Some(&Err(SourceError::RateLimited))
    );
    assert_eq!(
        snapshot.graph_users.get(USER_3),
        Some(&Err(SourceError::RateLimited))
    );
    assert_eq!(
        *graph_paths.lock().unwrap(),
        vec![format!("/users/{USER_1}"), format!("/users/{USER_2}")],
        "unrecoverable RateLimited on USER_2 must short-circuit USER_3"
    );

    let checks = rules::results(
        "northwind",
        &snapshot,
        &Parameters::default(),
        &EssentialEightSettings::defaults(),
        now,
        now,
    );
    for rule in [
        critical::RBAC_NO_GUEST_OWNERS,
        critical::RBAC_NO_DISABLED_ACCOUNTS,
    ] {
        let check = checks
            .iter()
            .find(|result| result.collection().rule.id == rule.id)
            .unwrap();
        assert_eq!(
            check.outcome(),
            Outcome::InsufficientEvidence,
            "rule {}",
            rule.id
        );
        assert!(
            check
                .collection()
                .coverage
                .reasons()
                .contains(&CoverageReason::RateLimit),
            "rule {} must record RateLimit coverage reason",
            rule.id
        );
    }
}
