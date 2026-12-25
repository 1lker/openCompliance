use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::Path,
    time::Duration,
};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::*;
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
};

const ORIGIN: &str = "http://127.0.0.1:3000";

async fn test_pool() -> PgPool {
    crate::test_support::connect_and_migrate_env("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .await
}

fn base_app(pool: PgPool) -> Router {
    app_for_mode(pool, false)
}

fn app_for_mode(pool: PgPool, multi_workspace: bool) -> Router {
    let mut access = AccessPolicy::new(ORIGIN, false, false).unwrap();
    access.multi_workspace = multi_workspace;
    crate::app(
        AppState {
            pool,
            evidence_store: None,
            access,
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    )
}

fn throttled_app(pool: PgPool, settings: Settings) -> (Router, ManualClock) {
    let clock = ManualClock::new();
    let throttle = SignInThrottle::with_clock(settings, clock.clock());
    let router = base_app(pool).layer(Extension(throttle));
    (router, clock)
}

/// Unique RFC 3849 documentation IPv6 address per test run so parallel DB tests never collide on
/// `sign_in_throttle_source`.
fn unique_test_ip() -> IpAddr {
    let mut bytes = [0u8; 8];
    getrandom::fill(&mut bytes).unwrap();
    let segments = [
        0x2001,
        0x0db8,
        0x0000,
        0x0000,
        u16::from_be_bytes([bytes[0], bytes[1]]),
        u16::from_be_bytes([bytes[2], bytes[3]]),
        u16::from_be_bytes([bytes[4], bytes[5]]),
        u16::from_be_bytes([bytes[6], bytes[7]]),
    ];
    IpAddr::V6(Ipv6Addr::from(segments))
}

async fn post_session(
    app: &Router,
    peer_ip: IpAddr,
    xff: Option<&str>,
    body: Value,
) -> (StatusCode, Option<u64>, Option<String>, Value) {
    let mut builder = Request::post("/api/session")
        .header(header::ORIGIN, ORIGIN)
        .header(header::CONTENT_TYPE, "application/json");
    if let Some(xff) = xff {
        builder = builder.header("x-forwarded-for", xff);
    }
    let mut request = builder.body(Body::from(body.to_string())).unwrap();
    request
        .extensions_mut()
        .insert(ConnectInfo(SocketAddr::new(peer_ip, 40000)));
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let retry_after = response
        .headers()
        .get(header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    let cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .map(str::to_owned);
    let bytes = to_bytes(response.into_body(), 32 * 1024).await.unwrap();
    let payload = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, retry_after, cookie, payload)
}

async fn get_json(app: &Router, path: &str, cookie: &str) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::get(path)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn repeated_wrong_codes_from_one_source_are_throttled_produce_one_activity_event_and_recover_after_window()
 {
    let pool = test_pool().await;
    let workspace = format!("throttle-src-{}", &access::random_token().unwrap()[..16]);
    let valid_code =
        crate::members::codes::issue_code(&pool, &workspace, "operator", Role::Operator, None)
            .await
            .unwrap();
    let (app, clock) = throttled_app(
        pool.clone(),
        Settings {
            source_max_attempts: 3,
            source_window_seconds: 60,
            member_max_attempts: 10,
            member_window_seconds: 60,
            trusted_proxies: Vec::new(),
        },
    );
    let source = unique_test_ip();
    let wrong_codes: Vec<String> = (0..5).map(|_| access::random_token().unwrap()).collect();

    for wrong in &wrong_codes[..3] {
        let (status, retry_after, _, body) =
            post_session(&app, source, None, json!({ "code": wrong })).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(retry_after.is_none());
        assert_eq!(body, json!({ "error": "sign_in_required" }));
    }

    // Attempts 4 and 5 from the same source are throttled with 429 + Retry-After.
    for wrong in &wrong_codes[3..] {
        let (status, retry_after, _, body) =
            post_session(&app, source, None, json!({ "code": wrong })).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(body, json!({ "error": "rate_limited" }));
        assert!(
            retry_after.is_some_and(|seconds| (1..=60).contains(&seconds)),
            "expected Retry-After in 1..=60, got {retry_after:?}"
        );
    }

    // Even the valid code is blocked while the source window is active, and is NOT consumed.
    let (status, retry_after, _, body) =
        post_session(&app, source, None, json!({ "code": valid_code })).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body, json!({ "error": "rate_limited" }));
    assert!(retry_after.is_some_and(|seconds| (1..=60).contains(&seconds)));

    // Exactly ONE summarized Activity event exists for this source burst, and never exposes any
    // wrong or valid access code.
    #[derive(sqlx::FromRow)]
    struct ThrottledEventRow {
        workspace_id: String,
        member_id: String,
        sign_in_throttle_scope: String,
        sign_in_throttle_attempts: i32,
        sign_in_throttle_window_seconds: i32,
        audit_item_id: Option<String>,
        row_json: String,
    }
    let rows: Vec<ThrottledEventRow> = sqlx::query_as(
        "SELECT workspace_id, member_id, sign_in_throttle_scope, sign_in_throttle_attempts,
                sign_in_throttle_window_seconds, audit_item_id, to_jsonb(e)::text AS row_json
         FROM access_events e
         WHERE kind = $1 AND sign_in_throttle_source = $2",
    )
    .bind(THROTTLED_EVENT_KIND)
    .bind(source.to_string())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(rows.len(), 1, "expected exactly one summarized event");
    let row = &rows[0];
    assert_ne!(row.workspace_id, access::DEMO_WORKSPACE);
    assert!(
        crate::valid_id(&row.member_id),
        "member_id must satisfy Activity ID rules: {:?}",
        row.member_id
    );
    assert_eq!(row.sign_in_throttle_scope, "source");
    assert_eq!(row.sign_in_throttle_attempts, 3);
    assert_eq!(row.sign_in_throttle_window_seconds, 60);
    assert!(row.audit_item_id.is_none());
    for secret in wrong_codes.iter().chain(std::iter::once(&valid_code)) {
        assert!(
            !row.row_json.contains(secret),
            "access code leaked into access_events row"
        );
    }

    // Once the throttle window elapses, the valid code works cleanly.
    clock.advance(Duration::from_secs(60));
    let (status, _, cookie, _) =
        post_session(&app, source, None, json!({ "code": valid_code })).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let cookie = cookie.expect("session cookie returned after window expires");
    let (session_status, session) = get_json(&app, "/api/session", &cookie).await;
    assert_eq!(session_status, StatusCode::OK);
    assert_eq!(session["workspaceId"], workspace);
    assert_eq!(session["memberId"], "operator");

    // Without a verified target on a shared installation, enforce the same limit but
    // never expose the source address to any company.
    let shared = app_for_mode(pool.clone(), true).layer(Extension(SignInThrottle::with_clock(
        Settings {
            source_max_attempts: 1,
            ..Settings::default()
        },
        clock.clock(),
    )));
    for input in [
        json!({"code":wrong_codes[0]}),
        json!({"code":wrong_codes[0],"workspaceId":workspace,"memberId":"operator"}),
    ] {
        let source = unique_test_ip();
        for expected in [StatusCode::UNAUTHORIZED, StatusCode::TOO_MANY_REQUESTS] {
            let (status, _, _, _) = post_session(&shared, source, None, input.clone()).await;
            assert_eq!(status, expected);
        }
        let leaked = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM access_events WHERE sign_in_throttle_source = $1)",
        )
        .bind(source.to_string())
        .fetch_one(&pool)
        .await
        .unwrap();
        assert!(!leaked);
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn repeated_wrong_codes_targeting_one_member_across_sources_are_throttled_and_emit_one_workspace_activity_event()
 {
    let pool = test_pool().await;
    let workspace = format!("throttle-mem-{}", &access::random_token().unwrap()[..16]);
    let operator_code =
        crate::members::codes::issue_code(&pool, &workspace, "operator", Role::Operator, None)
            .await
            .unwrap();
    let target_code =
        crate::members::codes::issue_code(&pool, &workspace, "alice", Role::Tester, None)
            .await
            .unwrap();
    let (app, clock) = throttled_app(
        pool.clone(),
        Settings {
            source_max_attempts: 10,
            source_window_seconds: 120,
            member_max_attempts: 3,
            member_window_seconds: 120,
            trusted_proxies: Vec::new(),
        },
    );

    let wrong_codes: Vec<String> = (0..4).map(|_| access::random_token().unwrap()).collect();
    let alice_attempt_ips = [unique_test_ip(), unique_test_ip(), unique_test_ip()];
    for (wrong, ip) in wrong_codes[..3].iter().zip(alice_attempt_ips) {
        let (status, retry_after, _, body) = post_session(
            &app,
            ip,
            None,
            json!({ "code": wrong, "workspaceId": workspace, "memberId": "alice" }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(retry_after.is_none());
        assert_eq!(body, json!({ "error": "sign_in_required" }));
    }

    // Attempt 4 from a brand-new IP is throttled by the per-member limit.
    let (status, retry_after, _, body) = post_session(
        &app,
        unique_test_ip(),
        None,
        json!({ "code": wrong_codes[3], "workspaceId": workspace, "memberId": "alice" }),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body, json!({ "error": "rate_limited" }));
    assert!(retry_after.is_some_and(|seconds| (1..=120).contains(&seconds)));

    // A claimed identity alone cannot lock out the owner of a valid sign-in link.
    let alice_ip = unique_test_ip();
    let (status, retry_after, alice_cookie, _) =
        post_session(&app, alice_ip, None, json!({ "code": target_code })).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(retry_after.is_none());
    let (status, session) = get_json(&app, "/api/session", &alice_cookie.unwrap()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(session["memberId"], "alice");
    let (status, _, cookie, _) =
        post_session(&app, alice_ip, None, json!({ "code": target_code })).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(cookie.is_none());

    // Operator signs in from another IP and inspects Activity: exactly ONE summarized
    // sign_in_throttled event for Alice (ignoring any parallel test's system-scoped source event
    // attributed when this workspace was transiently the sole active private workspace), never
    // exposing any code.
    let (op_status, _, op_cookie, _) = post_session(
        &app,
        unique_test_ip(),
        None,
        json!({ "code": operator_code }),
    )
    .await;
    assert_eq!(op_status, StatusCode::NO_CONTENT);
    let op_cookie = op_cookie.unwrap();
    let (activity_status, activity) = get_json(&app, "/api/workspace/activity", &op_cookie).await;
    assert_eq!(activity_status, StatusCode::OK);
    let throttled_events: Vec<&Value> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| {
            event["kind"] == THROTTLED_EVENT_KIND && event["memberId"] != SYSTEM_MEMBER_ID
        })
        .collect();
    assert_eq!(throttled_events.len(), 1);
    assert_eq!(throttled_events[0]["memberId"], "alice");
    assert!(throttled_events[0]["auditItemId"].is_null());
    let activity_text = activity.to_string();
    for secret in wrong_codes.iter().chain(std::iter::once(&target_code)) {
        assert!(!activity_text.contains(secret));
    }

    let own_ip_events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE kind = $1 AND sign_in_throttle_source IN ($2, $3, $4)",
    )
    .bind(THROTTLED_EVENT_KIND)
    .bind(alice_attempt_ips[0].to_string())
    .bind(alice_attempt_ips[1].to_string())
    .bind(alice_attempt_ips[2].to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(own_ip_events, 1);

    let (scope, attempts, window_seconds): (String, i32, i32) = sqlx::query_as(
        "SELECT sign_in_throttle_scope, sign_in_throttle_attempts, sign_in_throttle_window_seconds
         FROM access_events
         WHERE workspace_id = $1 AND member_id = 'alice' AND kind = $2",
    )
    .bind(&workspace)
    .bind(THROTTLED_EVENT_KIND)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(scope, "member");
    assert_eq!(attempts, 3);
    assert_eq!(window_seconds, 120);

    // Unknown workspace/member targets throttle identically without leaking existence or failing DB writes.
    let ghost_workspace = format!("ghost-ws-{}", &access::random_token().unwrap()[..12]);
    for _ in 0..3 {
        let (status, _, _, body) = post_session(
            &app,
            unique_test_ip(),
            None,
            json!({
                "code": access::random_token().unwrap(),
                "workspaceId": ghost_workspace,
                "memberId": "ghost"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(body, json!({ "error": "sign_in_required" }));
    }
    let (ghost_status, ghost_retry, _, ghost_body) = post_session(
        &app,
        unique_test_ip(),
        None,
        json!({
            "code": access::random_token().unwrap(),
            "workspaceId": ghost_workspace,
            "memberId": "ghost"
        }),
    )
    .await;
    assert_eq!(ghost_status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(ghost_body, json!({ "error": "rate_limited" }));
    assert!(ghost_retry.is_some());

    // The same protection applies when the link carries the correct member hints.
    let fresh_code =
        crate::members::codes::issue_code(&pool, &workspace, "alice", Role::Tester, None)
            .await
            .unwrap();
    for wrong in &wrong_codes[..3] {
        let (status, _, _, _) = post_session(
            &app,
            unique_test_ip(),
            None,
            json!({ "code": wrong, "workspaceId": workspace, "memberId": "alice" }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, _, cookie, _) = post_session(
        &app,
        alice_ip,
        None,
        json!({ "code": fresh_code, "workspaceId": workspace, "memberId": "operator" }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(cookie.is_none());
    let (status, _, cookie, _) = post_session(
        &app,
        alice_ip,
        None,
        json!({ "code": fresh_code, "workspaceId": workspace, "memberId": "alice" }),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(cookie.is_some());

    clock.advance(Duration::from_secs(120));
    let (status, _, _, _) = post_session(
        &app,
        unique_test_ip(),
        None,
        json!({ "code": wrong_codes[0], "workspaceId": ghost_workspace, "memberId": "ghost" }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn trusted_proxy_headers_cannot_be_spoofed_by_untrusted_peers() {
    let pool = test_pool().await;

    // Default (no trusted proxies): rotating spoofed X-Forwarded-For values from one peer IP
    // still triggers per-source throttling on the third attempt.
    let (untrusted_app, _) = throttled_app(
        pool.clone(),
        Settings {
            source_max_attempts: 2,
            source_window_seconds: 60,
            member_max_attempts: 10,
            member_window_seconds: 60,
            trusted_proxies: Vec::new(),
        },
    );
    let attacker_peer = unique_test_ip();
    for spoofed in ["198.51.100.1", "198.51.100.2"] {
        let (status, _, _, _) = post_session(
            &untrusted_app,
            attacker_peer,
            Some(spoofed),
            json!({ "code": access::random_token().unwrap() }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, retry_after, _, _) = post_session(
        &untrusted_app,
        attacker_peer,
        Some("198.51.100.3"),
        json!({ "code": access::random_token().unwrap() }),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert!(retry_after.is_some());

    // Opt-in trusted proxy CIDR: requests via the proxy are throttled per forwarded client IP,
    // while a direct untrusted peer still cannot spoof X-Forwarded-For.
    let (proxied_app, _) = throttled_app(
        pool,
        Settings {
            source_max_attempts: 2,
            source_window_seconds: 60,
            member_max_attempts: 10,
            member_window_seconds: 60,
            trusted_proxies: vec![IpNetwork::parse("172.16.0.0/12").unwrap()],
        },
    );
    let nginx_peer = IpAddr::V4(Ipv4Addr::new(172, 18, 0, 3));
    let client_a = unique_test_ip().to_string();
    let client_b = unique_test_ip().to_string();
    for _ in 0..2 {
        let (status, _, _, _) = post_session(
            &proxied_app,
            nginx_peer,
            Some(&format!("192.0.2.5, {client_a}")),
            json!({ "code": access::random_token().unwrap() }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    // Client A is throttled (even if the spoofed leftmost header changes), Client B is not.
    let (status_a, _, _, _) = post_session(
        &proxied_app,
        nginx_peer,
        Some(&format!("192.0.2.6, {client_a}")),
        json!({ "code": access::random_token().unwrap() }),
    )
    .await;
    assert_eq!(status_a, StatusCode::TOO_MANY_REQUESTS);

    let (status_b, _, _, _) = post_session(
        &proxied_app,
        nginx_peer,
        Some(&client_b),
        json!({ "code": access::random_token().unwrap() }),
    )
    .await;
    assert_eq!(status_b, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn successful_sign_in_does_not_reset_the_source_ip_failure_counter() {
    let pool = test_pool().await;
    let workspace = format!("throttle-rst-{}", &access::random_token().unwrap()[..16]);
    let valid_code =
        crate::members::codes::issue_code(&pool, &workspace, "helper", Role::Participant, None)
            .await
            .unwrap();
    let (app, _) = throttled_app(
        pool,
        Settings {
            source_max_attempts: 3,
            source_window_seconds: 60,
            member_max_attempts: 10,
            member_window_seconds: 60,
            trusted_proxies: Vec::new(),
        },
    );
    let source = unique_test_ip();

    for _ in 0..2 {
        let (status, _, _, _) = post_session(
            &app,
            source,
            None,
            json!({ "code": access::random_token().unwrap() }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    // Valid sign-in succeeds, but must NOT clear the source IP's accumulated failures.
    let (status, _, _, _) = post_session(&app, source, None, json!({ "code": valid_code })).await;
    assert_eq!(status, StatusCode::NO_CONTENT);

    // One more failure reaches the source limit of 3, and the next request is throttled.
    let (status, _, _, _) = post_session(
        &app,
        source,
        None,
        json!({ "code": access::random_token().unwrap() }),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, retry_after, _, body) = post_session(
        &app,
        source,
        None,
        json!({ "code": access::random_token().unwrap() }),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body, json!({ "error": "rate_limited" }));
    assert!(retry_after.is_some());
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn throttled_sign_in_records_member_events_only_for_real_private_workspace_members() {
    let pool = test_pool().await;
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap();
    let example_turn =
        crate::test_support::acquire_serialized_test_turn(&url, access::WORKSPACE).await;

    sqlx::query("INSERT INTO workspaces (id) VALUES ($1) ON CONFLICT DO NOTHING")
        .bind(access::WORKSPACE)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO workspace_members (workspace_id, member_id, role)
         VALUES ($1, $2, 'operator') ON CONFLICT DO NOTHING",
    )
    .bind(access::WORKSPACE)
    .bind(crate::members::example_roster::OPERATOR)
    .execute(&pool)
    .await
    .unwrap();

    let suffix = &access::random_token().unwrap()[..16];
    let workspace = format!("throttle-audit-{suffix}");
    let _valid_code =
        crate::members::codes::issue_code(&pool, &workspace, "real_alice", Role::Operator, None)
            .await
            .unwrap();

    let (member_app, _) = throttled_app(
        pool.clone(),
        Settings {
            source_max_attempts: 10,
            source_window_seconds: 120,
            member_max_attempts: 3,
            member_window_seconds: 120,
            trusted_proxies: Vec::new(),
        },
    );

    // Real workspace ('default') + non-existent memberId: identical 401/429 responses, zero bogus
    // member_id rows written into access_events.
    let fake_default = format!("fake_user_{suffix}");
    for _ in 0..3 {
        let (status, retry_after, _, body) = post_session(
            &member_app,
            unique_test_ip(),
            None,
            json!({
                "code": access::random_token().unwrap(),
                "workspaceId": "default",
                "memberId": fake_default
            }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(retry_after.is_none());
        assert_eq!(body, json!({ "error": "sign_in_required" }));
    }
    let (status, retry_after, _, body) = post_session(
        &member_app,
        unique_test_ip(),
        None,
        json!({
            "code": access::random_token().unwrap(),
            "workspaceId": "default",
            "memberId": fake_default
        }),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body, json!({ "error": "rate_limited" }));
    assert!(retry_after.is_some_and(|seconds| (1..=120).contains(&seconds)));

    let fake_default_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = 'default' AND member_id = $1 AND kind = $2",
    )
    .bind(&fake_default)
    .bind(THROTTLED_EVENT_KIND)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        fake_default_rows, 0,
        "non-existent memberId in 'default' must not write a bogus member_id access_events row"
    );

    // Real private workspace + non-existent memberId: identical 401/429, zero bogus rows.
    let fake_private = format!("fake_priv_{suffix}");
    for _ in 0..3 {
        let (status, retry_after, _, body) = post_session(
            &member_app,
            unique_test_ip(),
            None,
            json!({
                "code": access::random_token().unwrap(),
                "workspaceId": workspace,
                "memberId": fake_private
            }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(retry_after.is_none());
        assert_eq!(body, json!({ "error": "sign_in_required" }));
    }
    let (status, retry_after, _, body) = post_session(
        &member_app,
        unique_test_ip(),
        None,
        json!({
            "code": access::random_token().unwrap(),
            "workspaceId": workspace,
            "memberId": fake_private
        }),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body, json!({ "error": "rate_limited" }));
    assert!(retry_after.is_some_and(|seconds| (1..=120).contains(&seconds)));

    let fake_private_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND member_id = $2 AND kind = $3",
    )
    .bind(&workspace)
    .bind(&fake_private)
    .bind(THROTTLED_EVENT_KIND)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        fake_private_rows, 0,
        "non-existent memberId in private workspace must not write a bogus member_id row"
    );

    // Example workspace + real member: identical 401/429, zero member-scoped rows written to the
    // example workspace.
    let example_member_ips = [unique_test_ip(), unique_test_ip(), unique_test_ip()];
    for ip in example_member_ips {
        let (status, retry_after, _, body) = post_session(
            &member_app,
            ip,
            None,
            json!({
                "code": access::random_token().unwrap(),
                "workspaceId": access::WORKSPACE,
                "memberId": crate::members::example_roster::OPERATOR
            }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(retry_after.is_none());
        assert_eq!(body, json!({ "error": "sign_in_required" }));
    }
    let (status, retry_after, _, body) = post_session(
        &member_app,
        unique_test_ip(),
        None,
        json!({
            "code": access::random_token().unwrap(),
            "workspaceId": access::WORKSPACE,
            "memberId": crate::members::example_roster::OPERATOR
        }),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body, json!({ "error": "rate_limited" }));
    assert!(retry_after.is_some_and(|seconds| (1..=120).contains(&seconds)));

    let example_member_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND kind = $2 AND sign_in_throttle_source IN ($3, $4, $5)",
    )
    .bind(access::WORKSPACE)
    .bind(THROTTLED_EVENT_KIND)
    .bind(example_member_ips[0].to_string())
    .bind(example_member_ips[1].to_string())
    .bind(example_member_ips[2].to_string())
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(
        example_member_rows, 0,
        "example workspace must not receive member-scoped sign_in_throttled rows"
    );

    // Real member of a real private workspace still gets a member-scoped sign_in_throttled row.
    for _ in 0..3 {
        let (status, retry_after, _, body) = post_session(
            &member_app,
            unique_test_ip(),
            None,
            json!({
                "code": access::random_token().unwrap(),
                "workspaceId": workspace,
                "memberId": "real_alice"
            }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(retry_after.is_none());
        assert_eq!(body, json!({ "error": "sign_in_required" }));
    }
    let (status, retry_after, _, body) = post_session(
        &member_app,
        unique_test_ip(),
        None,
        json!({
            "code": access::random_token().unwrap(),
            "workspaceId": workspace,
            "memberId": "real_alice"
        }),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body, json!({ "error": "rate_limited" }));
    assert!(retry_after.is_some_and(|seconds| (1..=120).contains(&seconds)));

    let real_member_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND member_id = 'real_alice' AND kind = $2
           AND sign_in_throttle_scope = 'member'
           AND sign_in_throttle_attempts = 3
           AND sign_in_throttle_window_seconds = 120",
    )
    .bind(&workspace)
    .bind(THROTTLED_EVENT_KIND)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(real_member_rows, 1);

    // Source-level throttling with a non-existent memberId or the example workspace falls through
    // to a source-scoped event attributed to SYSTEM_MEMBER_ID outside demo/example workspaces.
    let (source_app, _) = throttled_app(
        pool.clone(),
        Settings {
            source_max_attempts: 2,
            source_window_seconds: 60,
            member_max_attempts: 10,
            member_window_seconds: 60,
            trusted_proxies: Vec::new(),
        },
    );

    let source_fake_ip = unique_test_ip();
    let fake_source_member = format!("fake_src_{suffix}");
    for _ in 0..2 {
        let (status, retry_after, _, body) = post_session(
            &source_app,
            source_fake_ip,
            None,
            json!({
                "code": access::random_token().unwrap(),
                "workspaceId": "default",
                "memberId": fake_source_member
            }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(retry_after.is_none());
        assert_eq!(body, json!({ "error": "sign_in_required" }));
    }
    let (status, retry_after, _, body) = post_session(
        &source_app,
        source_fake_ip,
        None,
        json!({
            "code": access::random_token().unwrap(),
            "workspaceId": "default",
            "memberId": fake_source_member
        }),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body, json!({ "error": "rate_limited" }));
    assert!(retry_after.is_some_and(|seconds| (1..=60).contains(&seconds)));

    let fake_source_events: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT workspace_id, member_id, sign_in_throttle_scope
         FROM access_events
         WHERE kind = $1 AND sign_in_throttle_source = $2",
    )
    .bind(THROTTLED_EVENT_KIND)
    .bind(source_fake_ip.to_string())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(fake_source_events.len(), 1);
    assert_ne!(fake_source_events[0].0, access::DEMO_WORKSPACE);
    assert_ne!(fake_source_events[0].0, access::WORKSPACE);
    assert_eq!(fake_source_events[0].1, SYSTEM_MEMBER_ID);
    assert_eq!(fake_source_events[0].2, "source");

    let source_example_ip = unique_test_ip();
    for _ in 0..2 {
        let (status, retry_after, _, body) = post_session(
            &source_app,
            source_example_ip,
            None,
            json!({
                "code": access::random_token().unwrap(),
                "workspaceId": access::WORKSPACE,
                "memberId": crate::members::example_roster::OPERATOR
            }),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(retry_after.is_none());
        assert_eq!(body, json!({ "error": "sign_in_required" }));
    }
    let (status, retry_after, _, body) = post_session(
        &source_app,
        source_example_ip,
        None,
        json!({
            "code": access::random_token().unwrap(),
            "workspaceId": access::WORKSPACE,
            "memberId": crate::members::example_roster::OPERATOR
        }),
    )
    .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(body, json!({ "error": "rate_limited" }));
    assert!(retry_after.is_some_and(|seconds| (1..=60).contains(&seconds)));

    let example_source_events: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT workspace_id, member_id, sign_in_throttle_scope
         FROM access_events
         WHERE kind = $1 AND sign_in_throttle_source = $2",
    )
    .bind(THROTTLED_EVENT_KIND)
    .bind(source_example_ip.to_string())
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(example_source_events.len(), 1);
    assert_ne!(example_source_events[0].0, access::DEMO_WORKSPACE);
    assert_ne!(example_source_events[0].0, access::WORKSPACE);
    assert_eq!(example_source_events[0].1, SYSTEM_MEMBER_ID);
    assert_eq!(example_source_events[0].2, "source");

    drop(example_turn);
}
