use std::time::Duration;

use axum::http::StatusCode;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{Value, json};

use super::{
    Config, Failure,
    auth::{
        API_KEY_FILE, AuthHeader, AuthMode, CLIENT_ID as ENV_CLIENT_ID, CLIENT_SECRET_FILE,
        CORE_OAUTH_SCOPES, REGION, Region, SCOPE_AUDIT_RECORDS, SCOPE_ONCALLS, SUBDOMAIN,
        SecretValue, TokenFailure, WORKSPACE, build_oauth_scope, valid_subdomain,
    },
    client::{CLASSIC_PAGINATION_MAX_RECORDS, CursorPage, PagerdutyClient, classify_http_error},
    observe,
    rules::{
        EscalationPolicy, EscalationRule, EscalationTarget, Inputs, JUDGE, Oncall, Outcome, RULE,
        Receipt, Schedule, Service, ServiceCoverageStatus, SourceError, User,
        evaluate_service_coverage, service_coverage_result,
    },
    run_complete,
    test_support::{
        ACCESS_TOKEN, API_KEY, CLIENT_ID, CLIENT_SECRET, FakePagerduty, ONCALLS_FIRST_PAGE,
        POLICIES_FIRST_PAGE, Page, SCHEDULES_FIRST_PAGE, SERVICES_FIRST_PAGE, USERS_FIRST_PAGE,
        api_key_file, classic_page, client_secret_file, cursor_page, secret_file_with,
        service_json,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CoverageReason, CoverageState, Outcome as ContractOutcome, health::HealthState, portable,
    },
    test_settings::Settings,
};

fn policy(public_demo: bool) -> AccessPolicy {
    let origin = if public_demo {
        "http://127.0.0.1:3000"
    } else {
        "https://compliance.northwind.example"
    };
    AccessPolicy::new(origin, public_demo, public_demo).unwrap()
}

fn lookup<'a>(entries: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |key| {
        entries
            .iter()
            .find_map(|(name, value)| (*name == key).then(|| (*value).to_owned()))
    }
}

fn sample_time() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-09T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn deadline_in(secs: u64) -> tokio::time::Instant {
    tokio::time::Instant::now() + Duration::from_secs(secs)
}

#[test]
fn config_validates_modes_regions_subdomains_and_redacts_secrets() {
    let ok_policy = policy(false);
    let demo_policy = policy(true);

    // Unconfigured returns Ok(None).
    assert!(
        Config::from_settings(&ok_policy, true, lookup(&[]))
            .unwrap()
            .is_none()
    );

    // Refuses public demo and missing shared OIDC.
    let api_key_entries = [
        (WORKSPACE, "northwind"),
        (API_KEY_FILE, "/run/secrets/pagerduty-api-key"),
    ];
    assert!(Config::from_settings(&demo_policy, true, lookup(&api_key_entries)).is_err());
    assert!(Config::from_settings(&ok_policy, false, lookup(&api_key_entries)).is_err());

    // Refuses demo workspace.
    assert!(
        Config::from_settings(
            &ok_policy,
            true,
            lookup(&[
                (WORKSPACE, "demo"),
                (API_KEY_FILE, "/run/secrets/pagerduty-api-key"),
            ])
        )
        .is_err()
    );

    // Mode A (API key): US default without subdomain.
    let us_key = Config::from_settings(&ok_policy, true, lookup(&api_key_entries))
        .unwrap()
        .unwrap();
    assert_eq!(us_key.workspace(), "northwind");
    assert_eq!(us_key.region(), Region::Us);
    assert_eq!(us_key.subdomain(), None);
    assert_eq!(us_key.auth_mode(), AuthMode::ApiKey);
    assert_eq!(us_key.target_id(), "https://api.pagerduty.com");
    assert_eq!(us_key.target_name(), "PagerDuty (US)");
    assert_eq!(
        us_key.auth_mode().credential_source_hint(),
        "API key file on the server"
    );

    // Mode A (API key): EU with optional subdomain label.
    let eu_key = Config::from_settings(
        &ok_policy,
        true,
        lookup(&[
            (WORKSPACE, "northwind"),
            (REGION, "EU"),
            (SUBDOMAIN, "Northwind-EU"),
            (API_KEY_FILE, "/run/secrets/pagerduty-api-key"),
        ]),
    )
    .unwrap()
    .unwrap();
    assert_eq!(eu_key.region(), Region::Eu);
    assert_eq!(eu_key.subdomain(), Some("northwind-eu"));
    assert_eq!(eu_key.target_id(), "https://northwind-eu.eu.pagerduty.com");
    assert_eq!(eu_key.target_name(), "PagerDuty (northwind-eu, EU)");

    // Mode B (Scoped OAuth): requires subdomain, client_id, client_secret_file.
    let oauth_entries = [
        (WORKSPACE, "northwind"),
        (REGION, "us"),
        (SUBDOMAIN, "northwind"),
        (ENV_CLIENT_ID, "pd-client-123"),
        (CLIENT_SECRET_FILE, "/run/secrets/pagerduty-oauth-secret"),
    ];
    let oauth = Config::from_settings(&ok_policy, true, lookup(&oauth_entries))
        .unwrap()
        .unwrap();
    assert_eq!(oauth.auth_mode(), AuthMode::OauthApp);
    assert_eq!(oauth.target_id(), "https://northwind.pagerduty.com");
    assert_eq!(oauth.target_name(), "PagerDuty (northwind, US)");
    assert_eq!(
        oauth.auth_mode().credential_source_hint(),
        "OAuth client secret file on the server"
    );

    // OAuth without subdomain is rejected.
    assert!(
        Config::from_settings(
            &ok_policy,
            true,
            lookup(&[
                (WORKSPACE, "northwind"),
                (ENV_CLIENT_ID, "pd-client-123"),
                (CLIENT_SECRET_FILE, "/run/secrets/pagerduty-oauth-secret"),
            ])
        )
        .is_err()
    );

    // Mutually exclusive: API key + OAuth together are rejected.
    assert!(
        Config::from_settings(
            &ok_policy,
            true,
            lookup(&[
                (WORKSPACE, "northwind"),
                (SUBDOMAIN, "northwind"),
                (API_KEY_FILE, "/run/secrets/pagerduty-api-key"),
                (ENV_CLIENT_ID, "pd-client-123"),
                (CLIENT_SECRET_FILE, "/run/secrets/pagerduty-oauth-secret"),
            ])
        )
        .is_err()
    );

    // Neither API key nor OAuth is rejected.
    assert!(Config::from_settings(&ok_policy, true, lookup(&[(WORKSPACE, "northwind")])).is_err());

    // Invalid region and subdomains rejected.
    assert!(
        Config::from_settings(
            &ok_policy,
            true,
            lookup(&[
                (WORKSPACE, "northwind"),
                (REGION, "ap"),
                (API_KEY_FILE, "/run/secrets/key"),
            ])
        )
        .is_err()
    );
    for bad_sub in ["", "-bad", "bad-", "bad.domain", "bad space", "a/b"] {
        assert!(!valid_subdomain(bad_sub), "should reject {bad_sub:?}");
    }
    assert!(valid_subdomain("a"));
    assert!(valid_subdomain("northwind-01"));

    // Debug output redacts file paths and secret contents.
    let debug_key = format!("{us_key:?}");
    assert!(!debug_key.contains("/run/secrets/pagerduty-api-key"));
    let debug_oauth = format!("{oauth:?}");
    assert!(!debug_oauth.contains("/run/secrets/pagerduty-oauth-secret"));
    let secret = SecretValue::new("super-secret-token-value").unwrap();
    let header = AuthHeader::from_api_key(&secret).unwrap();
    assert!(!format!("{secret:?}").contains("super-secret-token-value"));
    assert!(!format!("{header:?}").contains("super-secret-token-value"));
}

#[test]
fn http_error_classification_separates_auth_plan_gating_scope_and_pagination() {
    // 401 and codes 2006 / 2012 -> Authentication (NEVER ScopeDenied).
    assert_eq!(
        classify_http_error(StatusCode::UNAUTHORIZED, br#"{}"#),
        SourceError::Authentication
    );
    assert_eq!(
        classify_http_error(
            StatusCode::FORBIDDEN,
            br#"{"error":{"code":2006,"message":"Authentication failed"}}"#
        ),
        SourceError::Authentication
    );
    assert_eq!(
        classify_http_error(
            StatusCode::BAD_REQUEST,
            br#"{"error":{"code":2012,"message":"Your account is expired"}}"#
        ),
        SourceError::Authentication
    );

    // 402, code 2014, or plan-gating 403 -> PlanNotIncluded (OutOfLicence).
    assert_eq!(
        classify_http_error(StatusCode::PAYMENT_REQUIRED, br#"{}"#),
        SourceError::PlanNotIncluded
    );
    assert_eq!(
        classify_http_error(
            StatusCode::FORBIDDEN,
            br#"{"error":{"code":2014,"message":"Missing Account Ability"}}"#
        ),
        SourceError::PlanNotIncluded
    );
    assert_eq!(
        classify_http_error(
            StatusCode::FORBIDDEN,
            br#"{"error":{"message":"This feature is not included in your plan."}}"#
        ),
        SourceError::PlanNotIncluded
    );

    // Ordinary 403 -> ScopeDenied (MissingPermission).
    assert_eq!(
        classify_http_error(
            StatusCode::FORBIDDEN,
            br#"{"error":{"code":2007,"message":"Access denied: missing oncalls.read"}}"#
        ),
        SourceError::ScopeDenied
    );

    // 429 or code 2020 -> RateLimited.
    assert_eq!(
        classify_http_error(StatusCode::TOO_MANY_REQUESTS, br#"{}"#),
        SourceError::RateLimited
    );
    assert_eq!(
        classify_http_error(
            StatusCode::BAD_REQUEST,
            br#"{"error":{"code":2020,"message":"Rate limit exceeded"}}"#
        ),
        SourceError::RateLimited
    );

    // 400 offset ceiling -> PaginationGap; other 400 -> InvalidResponse.
    assert_eq!(
        classify_http_error(
            StatusCode::BAD_REQUEST,
            br#"{"error":{"message":"Offset exceeds maximum limit of 10000"}}"#
        ),
        SourceError::PaginationGap
    );
    assert_eq!(
        classify_http_error(
            StatusCode::BAD_REQUEST,
            br#"{"error":{"message":"Invalid parameter"}}"#
        ),
        SourceError::InvalidResponse
    );

    // 5xx -> Unavailable.
    assert_eq!(
        classify_http_error(StatusCode::SERVICE_UNAVAILABLE, br#"{}"#),
        SourceError::Unavailable
    );
}

#[tokio::test]
async fn oauth_token_exchange_supports_us_eu_audit_isolation_and_error_modes() {
    let fake = FakePagerduty::start().await;
    let client = PagerdutyClient::new(fake.origin.clone(), fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(5));
    let secret = SecretValue::new(CLIENT_SECRET).unwrap();

    // US core scopes.
    let _token = client
        .core_oauth_token(Region::Us, "northwind", CLIENT_ID, &secret, deadline_in(10))
        .await
        .unwrap();
    // EU isolated audit scope.
    let _audit = client
        .audit_oauth_token(Region::Eu, "northwind", CLIENT_ID, &secret, deadline_in(10))
        .await
        .unwrap();
    let scopes = fake.token_scopes();
    assert_eq!(
        scopes[0],
        build_oauth_scope(Region::Us, "northwind", &CORE_OAUTH_SCOPES)
    );
    assert_eq!(
        scopes[1],
        build_oauth_scope(Region::Eu, "northwind", &[SCOPE_AUDIT_RECORDS])
    );

    // invalid_scope -> ScopeDenied.
    fake.set_token_pages(vec![Page::json_status(
        StatusCode::BAD_REQUEST,
        json!({ "error": "invalid_scope", "error_description": "audit_records.read not granted" }),
    )]);
    assert_eq!(
        client
            .audit_oauth_token(Region::Us, "northwind", CLIENT_ID, &secret, deadline_in(10))
            .await
            .unwrap_err(),
        TokenFailure::ScopeDenied
    );

    // invalid_client -> Refused.
    fake.set_token_pages(vec![Page::json_status(
        StatusCode::BAD_REQUEST,
        json!({ "error": "invalid_client" }),
    )]);
    assert_eq!(
        client
            .core_oauth_token(Region::Us, "northwind", CLIENT_ID, &secret, deadline_in(10))
            .await
            .unwrap_err(),
        TokenFailure::Refused
    );

    // 429 retry recovers on second attempt.
    fake.set_token_pages(vec![
        Page::json_status(StatusCode::TOO_MANY_REQUESTS, json!({})),
        Page::ok(json!({
            "access_token": ACCESS_TOKEN,
            "token_type": "bearer",
            "expires_in": 86400
        })),
    ]);
    assert!(
        client
            .core_oauth_token(Region::Us, "northwind", CLIENT_ID, &secret, deadline_in(10))
            .await
            .is_ok()
    );

    // Persistent 429 exhausts retry budget -> RateLimited.
    fake.set_token_pages(vec![Page::json_status(
        StatusCode::TOO_MANY_REQUESTS,
        json!({}),
    )]);
    assert_eq!(
        client
            .core_oauth_token(Region::Us, "northwind", CLIENT_ID, &secret, deadline_in(10))
            .await
            .unwrap_err(),
        TokenFailure::RateLimited
    );
}

#[tokio::test]
async fn classic_pagination_enforces_multi_page_ceiling_truncation_and_empty_more_guards() {
    let fake = FakePagerduty::start().await;
    let client = PagerdutyClient::new(fake.origin.clone(), fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(5));
    let auth = AuthHeader::from_api_key(&SecretValue::new(API_KEY).unwrap()).unwrap();

    // Multi-page with overlapping duplicate across page boundary still completes when all 3 unique
    // items arrive.
    fake.set(
        "/services?limit=100&offset=0&total=true",
        vec![Page::ok(classic_page(
            "services",
            vec![
                service_json("S1", "Alpha", "active", Some("P1")),
                service_json("S2", "Beta", "active", Some("P1")),
            ],
            true,
            Some(3),
        ))],
    );
    fake.set(
        "/services?limit=100&offset=2&total=true",
        vec![Page::ok(classic_page(
            "services",
            vec![
                service_json("S2", "Beta", "active", Some("P1")),
                service_json("S3", "Gamma", "active", Some("P1")),
            ],
            false,
            Some(3),
        ))],
    );
    let listing = client.services(&auth, deadline_in(10)).await;
    assert_eq!(listing.error, None);
    assert_eq!(listing.items.len(), 3);

    // total > 10,000 classic ceiling -> PaginationGap.
    fake.set(
        "/services?limit=100&offset=0&total=true",
        vec![Page::ok(classic_page(
            "services",
            vec![service_json("S1", "Alpha", "active", Some("P1"))],
            true,
            Some(u64::from(CLASSIC_PAGINATION_MAX_RECORDS) + 1),
        ))],
    );
    let ceiling = client.services(&auth, deadline_in(10)).await;
    assert_eq!(ceiling.error, Some(SourceError::PaginationGap));

    // Truncated count (more: false, collected.len() < total) -> PaginationGap.
    fake.set(
        "/services?limit=100&offset=0&total=true",
        vec![Page::ok(classic_page(
            "services",
            vec![service_json("S1", "Alpha", "active", Some("P1"))],
            false,
            Some(5),
        ))],
    );
    let truncated = client.services(&auth, deadline_in(10)).await;
    assert_eq!(truncated.error, Some(SourceError::PaginationGap));

    // Empty page with more: true -> PaginationGap (no infinite loop).
    fake.set(
        "/services?limit=100&offset=0&total=true",
        vec![Page::ok(classic_page("services", vec![], true, Some(2)))],
    );
    let empty_more = client.services(&auth, deadline_in(10)).await;
    assert_eq!(empty_more.error, Some(SourceError::PaginationGap));

    // Missing required `more` field -> InvalidResponse.
    fake.set(
        "/services?limit=100&offset=0&total=true",
        vec![Page::ok(json!({ "services": [], "total": 0 }))],
    );
    let missing_more = client.services(&auth, deadline_in(10)).await;
    assert_eq!(missing_more.error, Some(SourceError::InvalidResponse));

    // 429 retry recovers cleanly.
    fake.set(
        "/services?limit=100&offset=0&total=true",
        vec![
            Page::json_status(StatusCode::TOO_MANY_REQUESTS, json!({})),
            Page::ok(classic_page(
                "services",
                vec![service_json("S1", "Alpha", "active", Some("P1"))],
                false,
                Some(1),
            )),
        ],
    );
    let retried = client.services(&auth, deadline_in(10)).await;
    assert_eq!(retried.error, None);
    assert_eq!(retried.items.len(), 1);
}

#[tokio::test]
async fn cursor_pagination_handles_multi_page_loops_empty_cursor_and_more_without_cursor() {
    let fake = FakePagerduty::start().await;
    let client = PagerdutyClient::new(fake.origin.clone(), fake.origin.clone()).unwrap();
    let auth = AuthHeader::from_api_key(&SecretValue::new(API_KEY).unwrap()).unwrap();

    #[derive(serde::Deserialize)]
    struct CursorEnvelope {
        items: Vec<Value>,
        #[serde(default)]
        more: Option<bool>,
        #[serde(default)]
        next_cursor: Option<String>,
    }

    let parse = |bytes: &[u8]| -> Option<CursorPage<String>> {
        let env: CursorEnvelope = serde_json::from_slice(bytes).ok()?;
        let items = env
            .items
            .into_iter()
            .filter_map(|v| v.get("id").and_then(Value::as_str).map(str::to_owned))
            .collect();
        Some(CursorPage {
            items,
            more: env.more,
            next_cursor: env.next_cursor,
        })
    };

    // Multi-page succeeds.
    fake.set(
        "/incidents/reviews?limit=100",
        vec![Page::ok(cursor_page(
            "items",
            vec![json!({"id": "R1"})],
            Some(true),
            Some("cur-2"),
        ))],
    );
    fake.set(
        "/incidents/reviews?limit=100&cursor=cur-2",
        vec![Page::ok(cursor_page(
            "items",
            vec![json!({"id": "R2"})],
            Some(false),
            None,
        ))],
    );
    let ok = client
        .paginate_cursor(
            "/incidents/reviews",
            &[],
            &auth,
            deadline_in(10),
            parse,
            |id| Some(id.clone()),
        )
        .await;
    assert_eq!(ok.error, None);
    assert_eq!(ok.items, vec!["R1", "R2"]);

    // Repeated cursor loop -> PaginationGap.
    fake.set(
        "/incidents/reviews?limit=100",
        vec![Page::ok(cursor_page(
            "items",
            vec![json!({"id": "R1"})],
            Some(true),
            Some("loop-cur"),
        ))],
    );
    fake.set(
        "/incidents/reviews?limit=100&cursor=loop-cur",
        vec![Page::ok(cursor_page(
            "items",
            vec![json!({"id": "R2"})],
            Some(true),
            Some("loop-cur"),
        ))],
    );
    let looped = client
        .paginate_cursor(
            "/incidents/reviews",
            &[],
            &auth,
            deadline_in(10),
            parse,
            |id| Some(id.clone()),
        )
        .await;
    assert_eq!(looped.error, Some(SourceError::PaginationGap));

    // Empty string cursor -> PaginationGap.
    fake.set(
        "/incidents/reviews?limit=100",
        vec![Page::ok(cursor_page(
            "items",
            vec![json!({"id": "R1"})],
            Some(true),
            Some(""),
        ))],
    );
    let empty_cursor = client
        .paginate_cursor(
            "/incidents/reviews",
            &[],
            &auth,
            deadline_in(10),
            parse,
            |id| Some(id.clone()),
        )
        .await;
    assert_eq!(empty_cursor.error, Some(SourceError::PaginationGap));

    // more == true with next_cursor == null -> PaginationGap.
    fake.set(
        "/incidents/reviews?limit=100",
        vec![Page::ok(cursor_page(
            "items",
            vec![json!({"id": "R1"})],
            Some(true),
            None,
        ))],
    );
    let missing_cursor = client
        .paginate_cursor(
            "/incidents/reviews",
            &[],
            &auth,
            deadline_in(10),
            parse,
            |id| Some(id.clone()),
        )
        .await;
    assert_eq!(missing_cursor.error, Some(SourceError::PaginationGap));
}

#[test]
fn rule1_evaluates_v2_v3_direct_user_no_oncall_disabled_zero_services_and_replays_offline() {
    let now = sample_time();
    let settings = Settings::defaults(&[]);

    // 1. Covered account: v2 schedule + v3 shift-based schedule (absent from v2 schedules!) +
    //    disabled service ignored -> Passed.
    let mut covered_inputs = Inputs::empty(now);
    covered_inputs.services = vec![
        Service {
            id: "SVC-V2".to_owned(),
            name: Some("Billing API".to_owned()),
            summary: None,
            status: "active".to_owned(),
            escalation_policy_id: Some("EP-V2".to_owned()),
            escalation_policy_summary: None,
        },
        Service {
            id: "SVC-V3".to_owned(),
            name: Some("Payments Shift Service".to_owned()),
            summary: None,
            status: "warning".to_owned(),
            escalation_policy_id: Some("EP-V3".to_owned()),
            escalation_policy_summary: None,
        },
        Service {
            id: "SVC-DISABLED".to_owned(),
            name: Some("Retired Service".to_owned()),
            summary: None,
            status: "disabled".to_owned(),
            escalation_policy_id: None,
            escalation_policy_summary: None,
        },
    ];
    covered_inputs.escalation_policies = vec![
        EscalationPolicy {
            id: "EP-V2".to_owned(),
            name: Some("Billing Policy".to_owned()),
            summary: None,
            escalation_rules: vec![EscalationRule {
                id: Some("R1".to_owned()),
                escalation_delay_in_minutes: Some(15),
                targets: vec![EscalationTarget {
                    id: "SCHED-V2".to_owned(),
                    kind: "schedule_reference".to_owned(),
                    summary: Some("Billing Primary".to_owned()),
                }],
            }],
        },
        EscalationPolicy {
            id: "EP-V3".to_owned(),
            name: Some("Payments v3 Policy".to_owned()),
            summary: None,
            escalation_rules: vec![EscalationRule {
                id: Some("R2".to_owned()),
                escalation_delay_in_minutes: Some(15),
                targets: vec![EscalationTarget {
                    id: "SCHED-V3".to_owned(),
                    kind: "schedule_v3_reference".to_owned(),
                    summary: Some("Payments v3 Shifts".to_owned()),
                }],
            }],
        },
    ];
    // Note: SCHED-V3 is intentionally absent from v2 GET /schedules!
    covered_inputs.schedules = vec![Schedule {
        id: "SCHED-V2".to_owned(),
        name: Some("Billing Primary".to_owned()),
        summary: None,
        time_zone: Some("UTC".to_owned()),
        users: Vec::new(),
    }];
    covered_inputs.oncalls = vec![
        Oncall {
            escalation_policy_id: Some("EP-V2".to_owned()),
            escalation_policy_summary: None,
            escalation_level: Some(1),
            schedule_id: Some("SCHED-V2".to_owned()),
            schedule_kind: Some("schedule_reference".to_owned()),
            schedule_summary: Some("Billing Primary".to_owned()),
            user_id: Some("U1".to_owned()),
            user_summary: Some("Fallback Name".to_owned()),
            start: Some(now - ChronoDuration::hours(1)),
            end: Some(now + ChronoDuration::hours(4)),
        },
        Oncall {
            escalation_policy_id: Some("EP-V3".to_owned()),
            escalation_policy_summary: None,
            escalation_level: Some(1),
            schedule_id: Some("SCHED-V3".to_owned()),
            schedule_kind: Some("schedule_v3_reference".to_owned()),
            schedule_summary: Some("Payments v3 Shifts".to_owned()),
            user_id: Some("U2".to_owned()),
            user_summary: Some("Samira Okafor".to_owned()),
            start: Some(now - ChronoDuration::hours(1)),
            end: Some(now + ChronoDuration::hours(4)),
        },
    ];
    covered_inputs.users = vec![User {
        id: "U1".to_owned(),
        name: Some("Priya Nair".to_owned()),
        summary: None,
        email: Some("priya@northwind.example".to_owned()),
        user_role: Some("admin".to_owned()),
    }];

    let receipt = Receipt::new(covered_inputs.clone(), &settings);
    let assessment = &receipt.assessments.service_coverage;
    assert_eq!(assessment.outcome, Outcome::Passed);
    assert_eq!(assessment.coverage, CoverageState::Complete);
    assert!(assessment.coverage_reasons.is_empty());
    assert_eq!(assessment.total_services, 3);
    assert_eq!(assessment.enabled_services, 2);
    assert_eq!(assessment.disabled_services, 1);
    assert_eq!(assessment.covered_services, 2);
    assert_eq!(
        assessment.services[0].current_responder_name.as_deref(),
        Some("Priya Nair")
    );
    assert_eq!(
        assessment.services[1].status,
        ServiceCoverageStatus::Covered
    );
    // Offline Receipt::replay matches bit-for-bit.
    assert_eq!(receipt.replay(&settings), receipt.assessments);
    // Portable bundle export + replay_judged verifies offline.
    let check = service_coverage_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &receipt.inputs,
        assessment,
        now,
    );
    let bundle = portable::export("northwind", &check).unwrap();
    let verified = bundle.replay_judged([RULE], &[JUDGE]).unwrap();
    assert_eq!(verified.outcome, ContractOutcome::Passed);

    // 2. Failing services: missing escalation policy, direct-user-only policy, expired on-call.
    let mut failing_inputs = Inputs::empty(now);
    failing_inputs.services = vec![
        Service {
            id: "SVC-NO-EP".to_owned(),
            name: Some("Orphan Service".to_owned()),
            summary: None,
            status: "active".to_owned(),
            escalation_policy_id: Some("EP-DELETED".to_owned()),
            escalation_policy_summary: None,
        },
        Service {
            id: "SVC-USER-ONLY".to_owned(),
            name: Some("Direct Page Service".to_owned()),
            summary: None,
            status: "active".to_owned(),
            escalation_policy_id: Some("EP-USER".to_owned()),
            escalation_policy_summary: None,
        },
        Service {
            id: "SVC-NO-ONCALL".to_owned(),
            name: Some("Empty Rotation Service".to_owned()),
            summary: None,
            status: "active".to_owned(),
            escalation_policy_id: Some("EP-EMPTY".to_owned()),
            escalation_policy_summary: None,
        },
    ];
    failing_inputs.escalation_policies = vec![
        EscalationPolicy {
            id: "EP-USER".to_owned(),
            name: Some("Direct User Policy".to_owned()),
            summary: None,
            escalation_rules: vec![EscalationRule {
                id: None,
                escalation_delay_in_minutes: Some(10),
                targets: vec![EscalationTarget {
                    id: "U1".to_owned(),
                    kind: "user_reference".to_owned(),
                    summary: Some("Priya Nair".to_owned()),
                }],
            }],
        },
        EscalationPolicy {
            id: "EP-EMPTY".to_owned(),
            name: Some("Empty Schedule Policy".to_owned()),
            summary: None,
            escalation_rules: vec![EscalationRule {
                id: None,
                escalation_delay_in_minutes: Some(10),
                targets: vec![EscalationTarget {
                    id: "SCHED-EMPTY".to_owned(),
                    kind: "schedule_reference".to_owned(),
                    summary: Some("Unstaffed Schedule".to_owned()),
                }],
            }],
        },
    ];
    failing_inputs.schedules = vec![Schedule {
        id: "SCHED-EMPTY".to_owned(),
        name: Some("Unstaffed Schedule".to_owned()),
        summary: None,
        time_zone: Some("UTC".to_owned()),
        users: Vec::new(),
    }];
    // Only an expired on-call exists for SCHED-EMPTY, plus a direct-user oncall (schedule: None).
    failing_inputs.oncalls = vec![
        Oncall {
            escalation_policy_id: Some("EP-EMPTY".to_owned()),
            escalation_policy_summary: None,
            escalation_level: Some(1),
            schedule_id: Some("SCHED-EMPTY".to_owned()),
            schedule_kind: Some("schedule_reference".to_owned()),
            schedule_summary: None,
            user_id: Some("U1".to_owned()),
            user_summary: None,
            start: Some(now - ChronoDuration::hours(5)),
            end: Some(now - ChronoDuration::hours(1)),
        },
        Oncall {
            escalation_policy_id: Some("EP-USER".to_owned()),
            escalation_policy_summary: None,
            escalation_level: Some(1),
            schedule_id: None,
            schedule_kind: None,
            schedule_summary: None,
            user_id: Some("U1".to_owned()),
            user_summary: None,
            start: None,
            end: None,
        },
    ];
    let (failing, _) = evaluate_service_coverage(&failing_inputs);
    assert_eq!(failing.outcome, Outcome::Failed);
    assert_eq!(failing.missing_escalation_policy_services, 1);
    assert_eq!(failing.no_schedule_services, 1);
    assert_eq!(failing.no_active_oncall_services, 1);
    let fail_check = service_coverage_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &failing_inputs,
        &failing,
        now,
    );
    let fail_verified = portable::export("northwind", &fail_check)
        .unwrap()
        .replay_judged([RULE], &[JUDGE])
        .unwrap();
    assert_eq!(fail_verified.outcome, ContractOutcome::Failed);

    // 3. Zero enabled services (only disabled service) -> Coverage::complete() +
    //    InsufficientEvidence, obeying portable.rs:212!
    let mut zero_enabled = Inputs::empty(now);
    zero_enabled.services = vec![Service {
        id: "SVC-OFF".to_owned(),
        name: Some("Disabled".to_owned()),
        summary: None,
        status: "disabled".to_owned(),
        escalation_policy_id: None,
        escalation_policy_summary: None,
    }];
    let (zero_assessment, _) = evaluate_service_coverage(&zero_enabled);
    assert_eq!(zero_assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(zero_assessment.coverage, CoverageState::Complete);
    assert!(zero_assessment.coverage_reasons.is_empty());
    let zero_check = service_coverage_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &zero_enabled,
        &zero_assessment,
        now,
    );
    let zero_verified = portable::export("northwind", &zero_check)
        .unwrap()
        .replay_judged([RULE], &[JUDGE])
        .unwrap();
    assert_eq!(zero_verified.outcome, ContractOutcome::InsufficientEvidence);

    // 4. Incomplete listing (ScopeDenied) -> InsufficientEvidence + MissingPermission.
    let mut denied = covered_inputs;
    denied.oncalls.clear();
    denied.oncalls_error = Some(SourceError::ScopeDenied);
    denied.missing_scopes.push(SCOPE_ONCALLS.to_owned());
    let (denied_assessment, _) = evaluate_service_coverage(&denied);
    assert_eq!(denied_assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(denied_assessment.coverage, CoverageState::Partial);
    assert_eq!(
        denied_assessment.coverage_reasons,
        vec![CoverageReason::MissingPermission]
    );
    let denied_check = service_coverage_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &denied,
        &denied_assessment,
        now,
    );
    let denied_verified = portable::export("northwind", &denied_check)
        .unwrap()
        .replay_judged([RULE], &[JUDGE])
        .unwrap();
    assert_eq!(
        denied_verified.outcome,
        ContractOutcome::InsufficientEvidence
    );
}

#[test]
fn large_service_count_trims_within_portable_max_bytes_prioritizing_failures() {
    let now = sample_time();
    let mut inputs = Inputs::empty(now);
    inputs.escalation_policies = vec![EscalationPolicy {
        id: "EP1".to_owned(),
        name: Some("Primary Policy".to_owned()),
        summary: None,
        escalation_rules: vec![EscalationRule {
            id: None,
            escalation_delay_in_minutes: Some(15),
            targets: vec![EscalationTarget {
                id: "SCH1".to_owned(),
                kind: "schedule_reference".to_owned(),
                summary: Some("Primary Schedule".to_owned()),
            }],
        }],
    }];
    inputs.schedules = vec![Schedule {
        id: "SCH1".to_owned(),
        name: Some("Primary Schedule".to_owned()),
        summary: None,
        time_zone: Some("UTC".to_owned()),
        users: Vec::new(),
    }];
    inputs.oncalls = vec![Oncall {
        escalation_policy_id: Some("EP1".to_owned()),
        escalation_policy_summary: None,
        escalation_level: Some(1),
        schedule_id: Some("SCH1".to_owned()),
        schedule_kind: Some("schedule_reference".to_owned()),
        schedule_summary: Some("Primary Schedule".to_owned()),
        user_id: Some("U1".to_owned()),
        user_summary: Some("Priya Nair".to_owned()),
        start: Some(now - ChronoDuration::hours(1)),
        end: Some(now + ChronoDuration::hours(4)),
    }];

    // 400 services: 3 failing services plus 397 covered services -> well over 64 KiB untrimmed.
    for idx in 0..400u32 {
        let failing = idx >= 397;
        inputs.services.push(Service {
            id: format!("PSVC-{idx:04}"),
            name: Some(format!(
                "Production Service Number {idx:04} with detailed description for payload size"
            )),
            summary: None,
            status: "active".to_owned(),
            escalation_policy_id: (!failing).then(|| "EP1".to_owned()),
            escalation_policy_summary: None,
        });
    }

    let (assessment, _) = evaluate_service_coverage(&inputs);
    assert_eq!(assessment.outcome, Outcome::Failed);
    assert_eq!(assessment.enabled_services, 400);
    assert_eq!(assessment.covered_services, 397);
    assert_eq!(assessment.missing_escalation_policy_services, 3);

    let check = service_coverage_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &inputs,
        &assessment,
        now,
    );
    assert!(portable::fits("northwind", &check));
    let bundle = portable::export("northwind", &check).unwrap();
    let encoded = serde_json::to_vec(&bundle).unwrap();
    assert!(encoded.len() <= portable::MAX_BYTES);

    // Verify "Not listed" summary observation was appended and all 3 failing services were kept.
    let keys: Vec<&str> = check
        .observations()
        .iter()
        .map(|obs| obs.key.as_str())
        .collect();
    assert!(keys.contains(&"services-not-listed"));
    assert!(keys.contains(&"service-PSVC-0397"));
    assert!(keys.contains(&"service-PSVC-0398"));
    assert!(keys.contains(&"service-PSVC-0399"));

    // Offline replay still succeeds after trimming.
    let verified = bundle.replay_judged([RULE], &[JUDGE]).unwrap();
    assert_eq!(verified.outcome, ContractOutcome::Failed);
}

#[tokio::test]
async fn observe_works_with_api_key_and_oauth_and_never_leaks_secrets() {
    let now = Utc::now();
    let fake = FakePagerduty::start().await;
    fake.serve_all_covered(now);
    let settings = Settings::defaults(&[]);

    // Mode A: API key.
    let (_key_dir, key_path) = api_key_file();
    let key_config = Config::fixture_api_key(
        "northwind",
        Region::Us,
        Some("northwind"),
        fake.origin.clone(),
        key_path,
    );
    let collected_key = observe(&key_config, &settings, deadline_in(10)).await;
    assert_eq!(collected_key.failure, None);
    assert_eq!(collected_key.health.state, HealthState::Verified);
    assert_eq!(
        collected_key.receipt.assessments.service_coverage.outcome,
        Outcome::Passed
    );
    let key_check = service_coverage_result(
        "northwind",
        &key_config.target_id(),
        &key_config.target_name(),
        &collected_key.receipt.inputs,
        &collected_key.receipt.assessments.service_coverage,
        collected_key.started_at,
    );
    assert!(run_complete(&collected_key, &[&key_check]));
    let key_receipt_json = serde_json::to_string(&collected_key.receipt).unwrap();
    let key_bundle_json =
        serde_json::to_string(&portable::export("northwind", &key_check).unwrap()).unwrap();
    assert!(!key_receipt_json.contains(API_KEY));
    assert!(!key_bundle_json.contains(API_KEY));

    // Mode B: Scoped OAuth in EU region.
    let (_sec_dir, sec_path) = client_secret_file();
    let oauth_config = Config::fixture_oauth(
        "northwind",
        Region::Eu,
        "northwind-eu",
        fake.origin.clone(),
        fake.origin.clone(),
        CLIENT_ID,
        sec_path,
    );
    let collected_oauth = observe(&oauth_config, &settings, deadline_in(10)).await;
    assert_eq!(collected_oauth.failure, None);
    assert_eq!(collected_oauth.health.state, HealthState::Verified);
    assert_eq!(
        collected_oauth.receipt.assessments.service_coverage.outcome,
        Outcome::Passed
    );
    assert_eq!(fake.token_hits(), 1);
    let oauth_receipt_json = serde_json::to_string(&collected_oauth.receipt).unwrap();
    assert!(!oauth_receipt_json.contains(CLIENT_SECRET));
    assert!(!oauth_receipt_json.contains(ACCESS_TOKEN));

    // Missing scope on /oncalls marks run_complete == false and health Degraded(MissingPermission).
    fake.set(
        ONCALLS_FIRST_PAGE,
        vec![Page::pd_error(
            StatusCode::FORBIDDEN,
            2007,
            "Access denied: missing oncalls.read",
        )],
    );
    let denied = observe(&key_config, &settings, deadline_in(10)).await;
    assert_eq!(denied.health.state, HealthState::Degraded);
    assert_eq!(
        denied.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    assert_eq!(
        denied.receipt.inputs.missing_scopes,
        vec![SCOPE_ONCALLS.to_owned()]
    );
    let denied_check = service_coverage_result(
        "northwind",
        &key_config.target_id(),
        &key_config.target_name(),
        &denied.receipt.inputs,
        &denied.receipt.assessments.service_coverage,
        denied.started_at,
    );
    assert!(!run_complete(&denied, &[&denied_check]));

    // Unreadable secret file -> Failure::SecretUnreadable, health Revoked(None).
    let (_empty_dir, empty_path) = secret_file_with("   \n");
    let bad_key_config = Config::fixture_api_key(
        "northwind",
        Region::Us,
        None,
        fake.origin.clone(),
        empty_path,
    );
    let unreadable = observe(&bad_key_config, &settings, deadline_in(10)).await;
    assert_eq!(unreadable.failure, Some(Failure::SecretUnreadable));
    assert_eq!(unreadable.health.state, HealthState::Revoked);
    assert_eq!(unreadable.health.reason, None);
    assert_eq!(
        unreadable.receipt.assessments.service_coverage.outcome,
        Outcome::InsufficientEvidence
    );

    assert!(fake.hits(SERVICES_FIRST_PAGE) >= 1);
    assert!(fake.hits(POLICIES_FIRST_PAGE) >= 1);
    assert!(fake.hits(SCHEDULES_FIRST_PAGE) >= 1);
    assert!(fake.hits(USERS_FIRST_PAGE) >= 1);
}

#[tokio::test]
async fn observe_handles_revoked_api_key_oauth_scope_denial_and_rate_limit_backoff() {
    let fake = FakePagerduty::start().await;
    fake.refuse_auth();
    let settings = Settings::defaults(&[]);

    // 401 on /services short-circuits remaining endpoints and marks health Revoked(None).
    let (_key_dir, key_path) = api_key_file();
    let key_config = Config::fixture_api_key_with_backoff(
        "northwind",
        Region::Us,
        Some("northwind"),
        fake.origin.clone(),
        key_path,
        Duration::from_millis(5),
    );
    let revoked = observe(&key_config, &settings, deadline_in(10)).await;
    assert_eq!(revoked.failure, None);
    assert_eq!(revoked.health.state, HealthState::Revoked);
    assert_eq!(revoked.health.reason, None);
    assert_eq!(
        revoked.receipt.inputs.services_error,
        Some(SourceError::Authentication)
    );
    assert_eq!(
        revoked.receipt.inputs.escalation_policies_error,
        Some(SourceError::Authentication)
    );
    assert_eq!(fake.hits(POLICIES_FIRST_PAGE), 0);

    // OAuth invalid_scope marks missing scopes and Degraded(MissingPermission) with failure=None.
    let fake_oauth = FakePagerduty::start().await;
    fake_oauth.set_token_pages(vec![Page::json_status(
        StatusCode::BAD_REQUEST,
        json!({ "error": "invalid_scope" }),
    )]);
    let (_sec_dir, sec_path) = client_secret_file();
    let oauth_config = Config::fixture_oauth_with_backoff(
        "northwind",
        Region::Us,
        "northwind",
        fake_oauth.origin.clone(),
        fake_oauth.origin.clone(),
        CLIENT_ID,
        sec_path,
        Duration::from_millis(5),
    );
    let scope_denied = observe(&oauth_config, &settings, deadline_in(10)).await;
    assert_eq!(scope_denied.failure, None);
    assert_eq!(scope_denied.health.state, HealthState::Degraded);
    assert_eq!(
        scope_denied.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    assert_eq!(scope_denied.receipt.inputs.missing_scopes.len(), 5);
}

#[test]
fn v2_missing_schedule_fails_and_portable_replay_rejects_tampered_judged_inputs() {
    let now = sample_time();
    let mut inputs = Inputs::empty(now);
    inputs.services = vec![Service {
        id: "SVC-DEL-SCHED".to_owned(),
        name: Some("Deleted Schedule Service".to_owned()),
        summary: None,
        status: "active".to_owned(),
        escalation_policy_id: Some("EP-DEL".to_owned()),
        escalation_policy_summary: None,
    }];
    inputs.escalation_policies = vec![EscalationPolicy {
        id: "EP-DEL".to_owned(),
        name: Some("Deleted Schedule Policy".to_owned()),
        summary: None,
        escalation_rules: vec![EscalationRule {
            id: None,
            escalation_delay_in_minutes: Some(15),
            targets: vec![EscalationTarget {
                id: "SCHED-GONE".to_owned(),
                kind: "schedule_reference".to_owned(),
                summary: Some("Removed Schedule".to_owned()),
            }],
        }],
    }];
    // Even if a stale oncall mentions SCHED-GONE, a v2 schedule_reference absent from /schedules
    // must fail as NoSchedule.
    inputs.oncalls = vec![Oncall {
        escalation_policy_id: Some("EP-DEL".to_owned()),
        escalation_policy_summary: None,
        escalation_level: Some(1),
        schedule_id: Some("SCHED-GONE".to_owned()),
        schedule_kind: Some("schedule_reference".to_owned()),
        schedule_summary: Some("Removed Schedule".to_owned()),
        user_id: Some("U1".to_owned()),
        user_summary: Some("Priya".to_owned()),
        start: Some(now - ChronoDuration::hours(1)),
        end: Some(now + ChronoDuration::hours(2)),
    }];

    let (assessment, _) = evaluate_service_coverage(&inputs);
    assert_eq!(assessment.outcome, Outcome::Failed);
    assert_eq!(assessment.no_schedule_services, 1);
    assert_eq!(
        assessment.services[0].status,
        ServiceCoverageStatus::NoSchedule
    );

    let check = service_coverage_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &inputs,
        &assessment,
        now,
    );
    let mut tampered = portable::export("northwind", &check).unwrap();
    // Tampering with outcome breaks both content address and judge verification.
    tampered.record["outcome"] = json!("passed");
    assert!(tampered.replay_judged([RULE], &[JUDGE]).is_err());
}
