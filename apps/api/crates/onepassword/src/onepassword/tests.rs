use std::{
    fmt::Write as _,
    sync::{Arc, Mutex},
    time::Duration,
};

use axum::http::StatusCode;
use chrono::{DateTime, Utc};
use serde_json::json;
use tracing_subscriber::layer::SubscriberExt;
use url::Url;

use super::{
    Config,
    client::{ClientSecret, OnePassword, TokenFailure, parse_region_origin, valid_account_id},
    observe, observe_with_mfa,
    rules::{MFA_JUDGE, MFA_RULE, Outcome, SourceError, mfa_result, result},
    test_support::{
        ACCESS_TOKEN, ACCOUNT_ID, AUDIT_EVENTS_PATH, CLIENT_ID, CLIENT_SECRET, FakeOnePassword,
        Page, USERS_FIRST_PAGE, complete_roster, events_page, hr_person, mfa_settings_with_sso,
        op_user, secret_file, secret_file_with, settings_with_grace, sign_in_event, unset_settings,
        users_page,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CoverageReason, Outcome as ContractOutcome, Provider, portable},
    hr_roster::Status as HrStatus,
    token_account::TokenAccount,
};

fn lookup<'a>(entries: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |key| {
        entries.iter().find_map(|(name, value)| {
            (*name == key && !value.is_empty()).then(|| (*value).to_owned())
        })
    }
}

fn fixed_time() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-09T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

#[test]
fn config_validates_regions_account_id_policy_and_redacts_secrets() {
    let policy = AccessPolicy::new("https://compliance.northwind.example", false, false).unwrap();
    let demo_policy = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();

    // Disabled when no settings are present.
    assert!(
        Config::from_settings(&policy, true, lookup(&[]))
            .unwrap()
            .is_none()
    );

    // Accepts all four official regional HTTPS origins.
    for (url, expected_label) in [
        ("https://api.1password.com", "1Password.com (US)"),
        ("https://api.1password.ca", "1Password.ca (CA)"),
        ("https://api.1password.eu", "1Password.eu (EU)"),
        (
            "https://api.ent.1password.com",
            "ent.1password.com (Enterprise)",
        ),
    ] {
        let (parsed, label) = parse_region_origin(url).expect(url);
        assert_eq!(label, expected_label);
        assert_eq!(parsed.origin().ascii_serialization(), url);
    }

    // Rejects unofficial, HTTP, path, query, fragment, port, userinfo URLs.
    for bad in [
        "http://api.1password.com",
        "https://api.1password.com:443",
        "https://api.1password.com/v1",
        "https://api.1password.com?foo=bar",
        "https://api.1password.com#frag",
        "https://user@api.1password.com",
        "https://evil.example",
    ] {
        assert!(parse_region_origin(bad).is_none(), "should reject {bad}");
    }

    // Account ID validation: 26 uppercase ASCII alphanumeric characters only.
    assert!(valid_account_id(ACCOUNT_ID));
    for bad in [
        "WX52YXL2MVEPBK43P3R4XMWKX",   // 25 chars
        "WX52YXL2MVEPBK43P3R4XMWKXIX", // 27 chars
        "wx52yxl2mvepbk43p3r4xmwkxi",  // lowercase
        "WX52YXL2MVEPBK43P3R4XMWKX-",  // punctuation
    ] {
        assert!(!valid_account_id(bad), "should reject {bad}");
    }

    let valid_entries = [
        ("OPEN_COMPLIANCE_ONEPASSWORD_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_ONEPASSWORD_BASE_URL",
            "https://api.1password.com",
        ),
        ("OPEN_COMPLIANCE_ONEPASSWORD_ACCOUNT_ID", ACCOUNT_ID),
        ("OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_ID", CLIENT_ID),
        (
            "OPEN_COMPLIANCE_ONEPASSWORD_CLIENT_SECRET_FILE",
            "/run/secrets/op-secret",
        ),
    ];

    // Refuses public demo and missing shared OIDC.
    assert!(Config::from_settings(&demo_policy, true, lookup(&valid_entries)).is_err());
    assert!(Config::from_settings(&policy, false, lookup(&valid_entries)).is_err());

    // Refuses demo workspace.
    let mut demo_ws = valid_entries;
    demo_ws[0].1 = "demo";
    assert!(Config::from_settings(&policy, true, lookup(&demo_ws)).is_err());

    // Refuses ':' in client ID (RFC 7617 Basic auth user-id forbids ':').
    let mut colon_client = valid_entries;
    colon_client[3].1 = "client-id:pasted-secret";
    assert!(Config::from_settings(&policy, true, lookup(&colon_client)).is_err());

    // Valid configuration loads cleanly and Debug never prints secret path or secret contents.
    let config = Config::from_settings(&policy, true, lookup(&valid_entries))
        .unwrap()
        .unwrap();
    assert_eq!(config.workspace(), "northwind");
    assert_eq!(config.target(), ACCOUNT_ID);
    assert_eq!(config.base_url(), "https://api.1password.com");
    assert_eq!(config.target_name(), "1Password (1Password.com (US))");
    let config_debug = format!("{config:?}");
    assert!(!config_debug.contains("/run/secrets/op-secret"));

    let secret = ClientSecret::new("super-secret-value\n").unwrap();
    assert!(!format!("{secret:?}").contains("super-secret-value"));
    assert!(ClientSecret::new("  \n ").is_none());
    assert!(ClientSecret::new("line1\nline2").is_none());
}

#[derive(Clone, Default)]
struct LogCapture(Arc<Mutex<Vec<String>>>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for LogCapture {
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut message = String::new();
        struct Visitor<'a>(&'a mut String);
        impl tracing::field::Visit for Visitor<'_> {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                let _ = write!(self.0, "{}={:?} ", field.name(), value);
            }
        }
        event.record(&mut Visitor(&mut message));
        self.0.lock().unwrap().push(message);
    }
}

#[tokio::test]
async fn secrets_and_bearer_tokens_never_appear_in_logs_receipts_or_checks() {
    let capture = LogCapture::default();
    let subscriber = tracing_subscriber::registry().with(capture.clone());
    let _guard = tracing::subscriber::set_default(subscriber);

    let fake = FakeOnePassword::start().await;
    let (_dir, secret_path) = secret_file_with(&format!("{CLIENT_SECRET}\n"));
    let config = Config::fixture(
        "northwind",
        fake.origin.clone(),
        ACCOUNT_ID,
        CLIENT_ID,
        secret_path,
    );
    let now = fixed_time();
    fake.serve_enrolled_and_suspended(now);

    let roster = complete_roster(
        Provider::Rippling,
        now,
        vec![
            hr_person("p1", HrStatus::Active, Some("ana@northwind.example"), None),
            hr_person("p2", HrStatus::Leaver, Some("cleo@northwind.example"), None),
        ],
    );
    let settings = settings_with_grace(7);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let collected = observe(&config, Some(roster), &settings, deadline).await;
    let check = result(
        "northwind",
        ACCOUNT_ID,
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &settings,
        collected.started_at,
    );

    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.key == "who-left-3-p2")
    );
    let inputs = &collected.receipt.inputs;
    let approved = super::test_support::settings_with_approved(Some(7), Some(&[]));
    let assessment = super::rules::assess(inputs, &approved);
    let failed = result(
        "northwind",
        ACCOUNT_ID,
        &config.target_name(),
        inputs,
        &assessment,
        &approved,
        collected.started_at,
    );
    assert_eq!(
        failed.failing_resources()[0].id,
        "user/OPUSER002ACTIVEBBBBBBBBBBB"
    );

    let mut disabled = inputs.clone();
    disabled.audit_events.account_mfa_disabled_events = 1;
    disabled.audit_events.last_account_mfa_disable_at = Some(now);
    let mfa_settings = mfa_settings_with_sso(false);
    let evaluate = |inputs: &super::rules::Inputs| {
        let assessment = super::rules::assess_mfa(inputs, &mfa_settings);
        mfa_result(
            "northwind",
            ACCOUNT_ID,
            &config.target_name(),
            inputs,
            &assessment,
            &mfa_settings,
            collected.started_at,
        )
    };
    let mfa = evaluate(&disabled);
    assert_eq!(
        mfa.failing_resources()
            .iter()
            .map(|r| r.id.as_str())
            .collect::<Vec<_>>(),
        [
            "user/OPUSER001ACTIVEAAAAAAAAAAA",
            "user/OPUSER002ACTIVEBBBBBBBBBBB"
        ]
    );
    disabled.audit_events.unattributed_user_mfa_disable_events = 1;
    assert!(evaluate(&disabled).failing_resources().is_empty());

    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let check_json = serde_json::to_string(&check).unwrap();
    let logs = capture.0.lock().unwrap().join("\n");
    let config_debug = format!("{config:?}");

    // Also test failure path logging & receipts.
    fake.refuse_client();
    let refused = observe(&config, None, &settings, deadline).await;
    let refused_json = serde_json::to_string(&refused.receipt).unwrap();
    let logs_after = capture.0.lock().unwrap().join("\n");

    let token_dbg = {
        let client = OnePassword::new(Url::parse("https://api.1password.com").unwrap()).unwrap();
        format!("{client:?} {:?}", ClientSecret::new(CLIENT_SECRET).unwrap())
    };

    for secret in [CLIENT_SECRET, ACCESS_TOKEN] {
        for haystack in [
            &receipt_json,
            &check_json,
            &refused_json,
            &logs,
            &logs_after,
            &config_debug,
            &token_dbg,
        ] {
            assert!(
                !haystack.contains(secret),
                "secret {secret} leaked into output"
            );
        }
    }
}

async fn spawn_raw_http_server(responses: Vec<(String, bool)>) -> Url {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = Url::parse(&format!("http://{}", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(async move {
        for (raw_response, stall) in responses {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut chunk = [0u8; 1024];
                while let Ok(n) = stream.read(&mut chunk).await {
                    if n == 0 {
                        break;
                    }
                    request.extend_from_slice(&chunk[..n]);
                    if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                        let headers = String::from_utf8_lossy(&request[..pos]);
                        let content_len = headers
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                            .unwrap_or(0);
                        if request.len() >= pos + 4 + content_len {
                            break;
                        }
                    }
                }
                let _ = stream.write_all(raw_response.as_bytes()).await;
                let _ = stream.flush().await;
                if stall {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            });
        }
    });
    origin
}

fn raw_http_ok(body: &str) -> String {
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[tokio::test]
async fn truncated_and_timed_out_403_bodies_never_fabricate_empty_bytes() {
    const TRUNCATED_403: &str = "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 64\r\nConnection: close\r\n\r\n{\"code\":";
    const TRUNCATED_400: &str = "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: 64\r\nConnection: close\r\n\r\n{\"error\":";
    const EMPTY_403: &str =
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    let now = fixed_time();
    let window_from = now - chrono::Duration::days(120);
    let secret = ClientSecret::new(CLIENT_SECRET).unwrap();
    let token_body = json!({
        "access_token": ACCESS_TOKEN,
        "token_type": "Bearer",
        "expires_in": 900,
        "scope": "users.view audit-events.view",
    })
    .to_string();
    let users_p1 = users_page(
        vec![op_user(
            "U1",
            "ana@northwind.example",
            Some("Ana"),
            Some("ACTIVE"),
        )],
        Some("cursor-p2"),
    )
    .to_string();
    let events_p1 = events_page(
        vec![sign_in_event(
            "evt-1",
            now - chrono::Duration::hours(1),
            Some("U1"),
            Some("ana@northwind.example"),
            true,
            "success",
        )],
        Some("cursor-e2"),
    )
    .to_string();

    // 1. Truncated/dropped 403 bodies on page 1 -> Unavailable (NEVER Authentication or ScopeDenied),
    //    and on page 2 after a valid page 1 -> PaginationGap; genuine Content-Length: 0 403 on
    //    Events API v3 still maps to Authentication.
    let origin = spawn_raw_http_server(vec![
        (raw_http_ok(&token_body), false),
        (TRUNCATED_403.to_owned(), false),
        (TRUNCATED_403.to_owned(), false),
        (raw_http_ok(&users_p1), false),
        (TRUNCATED_403.to_owned(), false),
        (raw_http_ok(&events_p1), false),
        (TRUNCATED_403.to_owned(), false),
        (EMPTY_403.to_owned(), false),
        (TRUNCATED_400.to_owned(), false),
    ])
    .await;
    let client = OnePassword::new(origin).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let token = client.token(CLIENT_ID, &secret, deadline).await.unwrap();

    let users_trunc = client.users(ACCOUNT_ID, &token, deadline).await;
    assert_eq!(users_trunc.error, Some(SourceError::Unavailable));

    let events_trunc = client
        .audit_events(ACCOUNT_ID, &token, window_from, now, deadline)
        .await;
    assert_eq!(events_trunc.error, Some(SourceError::Unavailable));

    let users_p2_trunc = client.users(ACCOUNT_ID, &token, deadline).await;
    assert_eq!(users_p2_trunc.error, Some(SourceError::PaginationGap));

    let events_p2_trunc = client
        .audit_events(ACCOUNT_ID, &token, window_from, now, deadline)
        .await;
    assert_eq!(events_p2_trunc.error, Some(SourceError::PaginationGap));

    let events_empty = client
        .audit_events(ACCOUNT_ID, &token, window_from, now, deadline)
        .await;
    assert_eq!(events_empty.error, Some(SourceError::Authentication));

    let token_trunc = client.token(CLIENT_ID, &secret, deadline).await;
    assert_eq!(token_trunc.unwrap_err(), TokenFailure::Unavailable);

    // 2. Stalled 403 bodies past a short deadline -> Unavailable on page 1, PaginationGap on page 2.
    let stalled_origin = spawn_raw_http_server(vec![
        (TRUNCATED_403.to_owned(), true),
        (TRUNCATED_403.to_owned(), true),
        (raw_http_ok(&events_p1), false),
        (TRUNCATED_403.to_owned(), true),
    ])
    .await;
    let stalled_client = OnePassword::new(stalled_origin).unwrap();

    let short_deadline = tokio::time::Instant::now() + Duration::from_millis(150);
    let users_timeout = stalled_client
        .users(ACCOUNT_ID, &token, short_deadline)
        .await;
    assert_eq!(users_timeout.error, Some(SourceError::Unavailable));

    let short_deadline = tokio::time::Instant::now() + Duration::from_millis(150);
    let events_timeout = stalled_client
        .audit_events(ACCOUNT_ID, &token, window_from, now, short_deadline)
        .await;
    assert_eq!(events_timeout.error, Some(SourceError::Unavailable));

    let short_deadline = tokio::time::Instant::now() + Duration::from_millis(200);
    let events_p2_timeout = stalled_client
        .audit_events(ACCOUNT_ID, &token, window_from, now, short_deadline)
        .await;
    assert_eq!(events_p2_timeout.error, Some(SourceError::PaginationGap));
}

#[tokio::test]
async fn mfa_audit_events_errors_yield_insufficient_evidence_never_pass_or_na() {
    let fake = FakeOnePassword::start().await;
    let (_dir, secret_path) = secret_file();
    let config = Config::fixture_with_backoff(
        "northwind",
        fake.origin.clone(),
        ACCOUNT_ID,
        CLIENT_ID,
        secret_path,
        Duration::from_millis(1),
    );
    let now = Utc::now();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);

    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(users_page(
            vec![op_user(
                "U1",
                "ana@northwind.example",
                Some("Ana Silva"),
                Some("ACTIVE"),
            )],
            None,
        ))],
    );

    struct GapCase {
        label: &'static str,
        expected_err: SourceError,
        expected_reason: CoverageReason,
        first_pages: Vec<Page>,
        page2: Option<Page>,
    }

    let cases = [
        GapCase {
            label: "permission_denied",
            expected_err: SourceError::ScopeDenied,
            expected_reason: CoverageReason::MissingPermission,
            first_pages: vec![Page::json_status(
                StatusCode::FORBIDDEN,
                json!({ "code": "permission_denied", "message": "missing audit-events.view" }),
            )],
            page2: None,
        },
        GapCase {
            label: "authentication_empty_403",
            expected_err: SourceError::Authentication,
            expected_reason: CoverageReason::CredentialRefused,
            first_pages: vec![Page::empty(StatusCode::FORBIDDEN)],
            page2: None,
        },
        GapCase {
            label: "authentication_401",
            expected_err: SourceError::Authentication,
            expected_reason: CoverageReason::CredentialRefused,
            first_pages: vec![Page::json_status(
                StatusCode::UNAUTHORIZED,
                json!({ "code": "unauthenticated", "message": "token revoked" }),
            )],
            page2: None,
        },
        GapCase {
            label: "rate_limited_429",
            expected_err: SourceError::RateLimited,
            expected_reason: CoverageReason::RateLimit,
            first_pages: vec![Page::json_status(
                StatusCode::TOO_MANY_REQUESTS,
                json!({ "code": "slow_down" }),
            )],
            page2: None,
        },
        GapCase {
            label: "pagination_gap_page2",
            expected_err: SourceError::PaginationGap,
            expected_reason: CoverageReason::PaginationGap,
            first_pages: vec![Page::ok(events_page(
                vec![sign_in_event(
                    "evt-page1",
                    now - chrono::Duration::hours(1),
                    Some("U1"),
                    Some("ana@northwind.example"),
                    true,
                    "success",
                )],
                Some("cursor-mfa-gap"),
            ))],
            page2: Some(Page::json_status(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "code": "internal", "message": "page 2 failed" }),
            )),
        },
    ];

    for GapCase {
        label,
        expected_err,
        expected_reason,
        first_pages,
        page2,
    } in cases
    {
        fake.set_first_events_pages(first_pages);
        if let Some(p2) = page2 {
            fake.set(
                &format!("{AUDIT_EVENTS_PATH}?page_token=cursor-mfa-gap"),
                vec![p2],
            );
        }

        for sso_enforced in [false, true] {
            let mfa_settings = mfa_settings_with_sso(sso_enforced);
            let collected =
                observe_with_mfa(&config, None, &unset_settings(), &mfa_settings, deadline).await;
            assert_eq!(
                collected.receipt.inputs.audit_events_error,
                Some(expected_err),
                "case {label} sso={sso_enforced}"
            );
            let mfa = collected.receipt.mfa_assessment.as_ref().unwrap();
            assert_eq!(
                mfa.outcome,
                Outcome::InsufficientEvidence,
                "case {label} sso={sso_enforced} must never pass or report not_applicable"
            );
            assert_eq!(
                mfa.coverage_reasons,
                vec![expected_reason],
                "case {label} sso={sso_enforced}"
            );
            assert!(mfa.accounts.is_empty());

            let check = mfa_result(
                "northwind",
                ACCOUNT_ID,
                &config.target_name(),
                &collected.receipt.inputs,
                mfa,
                &mfa_settings,
                collected.started_at,
            );
            let bundle = portable::export("northwind", &check).unwrap();
            assert_eq!(
                bundle
                    .replay_judged([MFA_RULE], &[MFA_JUDGE])
                    .unwrap()
                    .outcome,
                ContractOutcome::InsufficientEvidence,
                "offline replay for {label} sso={sso_enforced}"
            );
        }
    }
}
