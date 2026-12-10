use std::time::Duration;

use axum::http::StatusCode;
use chrono::{DateTime, Duration as ChronoDuration, SubsecRound, Utc};
use open_compliance_google_workspace::BACKOFF_DOUBLINGS;
use reqwest::header;
use serde_json::{Value, json};
use url::Url;

use super::{
    AUDIT_TRAIL, Config, Failure, INCIDENT_TIMINGS, JUDGES, PARAMETER_INPUTS,
    POST_INCIDENT_REVIEWS, RULES,
    auth::{
        API_KEY_FILE, AuthHeader, AuthMode, CLIENT_ID as ENV_CLIENT_ID, CLIENT_SECRET_FILE,
        CORE_OAUTH_SCOPES, EU_API_ORIGIN, OAUTH_TOKEN_ORIGIN, REGION, Region, SCOPE_AUDIT_RECORDS,
        SCOPE_ESCALATION_POLICIES, SCOPE_INCIDENT_REVIEWS, SCOPE_INCIDENTS, SCOPE_ONCALLS,
        SCOPE_SCHEDULES, SCOPE_SERVICES, SCOPE_USERS, SUBDOMAIN, SecretValue, TokenFailure,
        US_API_ORIGIN, WORKSPACE, build_oauth_scope, is_official_origin, retry_after,
        valid_subdomain, wait_for_retry,
    },
    client::{
        CLASSIC_PAGINATION_MAX_RECORDS, ClassicPage, CursorPage, PagerdutyClient,
        classify_http_error,
    },
    observe,
    routes::SCOPE_PURPOSES,
    rules::{
        ActionItem, AuditRecord, EscalationPolicy, EscalationRule, EscalationTarget,
        INCIDENT_LOOKBACK_DAYS, INCIDENT_TIMINGS_PARAMETERS, Incident, IncidentAcknowledgement,
        IncidentReview, IncidentTimingStatus, Inputs, JUDGE, MAJOR_INCIDENT_PRIORITIES, Oncall,
        Outcome, POST_INCIDENT_REVIEWS_PARAMETERS, RULE, Receipt, ReviewCheckStatus, RuleSettings,
        Schedule, Service, ServiceCoverageStatus, SourceError, User, audit_trail_result,
        evaluate_audit_trail, evaluate_incident_timings, evaluate_post_incident_reviews,
        evaluate_service_coverage, incident_overview_rows, incident_timings_result,
        normalize_priority_names, post_incident_reviews_result, service_coverage_result,
    },
    run_complete,
    test_support::{
        ACCESS_TOKEN, ACTION_ITEMS_FIRST_PAGE, API_KEY, AUDIT_ACCESS_TOKEN,
        AUDIT_RECORDS_FIRST_PAGE, CLIENT_ID, CLIENT_SECRET, FakePagerduty, INCIDENTS_FIRST_PAGE,
        ONCALLS_FIRST_PAGE, POLICIES_FIRST_PAGE, Page, REVIEWS_ACCESS_TOKEN, REVIEWS_FIRST_PAGE,
        SCHEDULES_FIRST_PAGE, SERVICES_FIRST_PAGE, USERS_FIRST_PAGE, api_key_file,
        audit_record_json, classic_page, client_secret_file, cursor_page, incident_json,
        log_entries_first_page, log_entry_json, oncall_json, secret_file_with, service_json,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome as ContractOutcome,
        health::HealthState, portable,
    },
    test_settings::{Settings, State as SettingState, Value as ParamValue},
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
            br#"{"error":{"code":2010,"message":"Access denied: missing oncalls.read"}}"#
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

    // US core scopes (6 scopes, without incident_reviews.read).
    assert_eq!(CORE_OAUTH_SCOPES.len(), 6);
    assert!(!CORE_OAUTH_SCOPES.contains(&SCOPE_INCIDENT_REVIEWS));
    let _token = client
        .core_oauth_token(Region::Us, "northwind", CLIENT_ID, &secret, deadline_in(10))
        .await
        .unwrap();
    // Isolated incident_reviews.read token.
    let _reviews = client
        .incident_reviews_oauth_token(Region::Us, "northwind", CLIENT_ID, &secret, deadline_in(10))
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
        build_oauth_scope(Region::Us, "northwind", &[SCOPE_INCIDENT_REVIEWS])
    );
    assert_eq!(
        scopes[2],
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
    let settings = RuleSettings::defaults();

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
    }];
    covered_inputs.oncalls = vec![
        Oncall {
            escalation_policy_id: Some("EP-V2".to_owned()),
            escalation_level: Some(1),
            schedule_id: Some("SCHED-V2".to_owned()),
            schedule_summary: Some("Billing Primary".to_owned()),
            user_id: Some("U1".to_owned()),
            user_summary: Some("Fallback Name".to_owned()),
            start: Some(now - ChronoDuration::hours(1)),
            end: Some(now + ChronoDuration::hours(4)),
        },
        Oncall {
            escalation_policy_id: Some("EP-V3".to_owned()),
            escalation_level: Some(1),
            schedule_id: Some("SCHED-V3".to_owned()),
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
    }];
    // Only an expired on-call exists for SCHED-EMPTY, plus a direct-user oncall (schedule: None).
    failing_inputs.oncalls = vec![
        Oncall {
            escalation_policy_id: Some("EP-EMPTY".to_owned()),
            escalation_level: Some(1),
            schedule_id: Some("SCHED-EMPTY".to_owned()),
            schedule_summary: None,
            user_id: Some("U1".to_owned()),
            user_summary: None,
            start: Some(now - ChronoDuration::hours(5)),
            end: Some(now - ChronoDuration::hours(1)),
        },
        Oncall {
            escalation_policy_id: Some("EP-USER".to_owned()),
            escalation_level: Some(1),
            schedule_id: None,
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
    }];
    inputs.oncalls = vec![Oncall {
        escalation_policy_id: Some("EP1".to_owned()),
        escalation_level: Some(1),
        schedule_id: Some("SCH1".to_owned()),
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
    let settings = RuleSettings::defaults();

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
    assert_eq!(
        collected_key.receipt.assessments.incident_timings.outcome,
        Outcome::Passed
    );
    assert_eq!(
        collected_key
            .receipt
            .assessments
            .post_incident_reviews
            .outcome,
        Outcome::Passed
    );
    assert_eq!(
        collected_key.receipt.assessments.audit_trail.outcome,
        Outcome::Passed
    );
    let key_service_check = service_coverage_result(
        "northwind",
        &key_config.target_id(),
        &key_config.target_name(),
        &collected_key.receipt.inputs,
        &collected_key.receipt.assessments.service_coverage,
        collected_key.started_at,
    );
    let key_timings_check = incident_timings_result(
        "northwind",
        &key_config.target_id(),
        &key_config.target_name(),
        &collected_key.receipt.inputs,
        &collected_key.receipt.assessments.incident_timings,
        &collected_key.settings.incident_timings,
        collected_key.started_at,
    );
    let key_reviews_check = post_incident_reviews_result(
        "northwind",
        &key_config.target_id(),
        &key_config.target_name(),
        &collected_key.receipt.inputs,
        &collected_key.receipt.assessments.post_incident_reviews,
        &collected_key.settings.post_incident_reviews,
        collected_key.started_at,
    );
    let key_audit_check = audit_trail_result(
        "northwind",
        &key_config.target_id(),
        &key_config.target_name(),
        &collected_key.receipt.inputs,
        &collected_key.receipt.assessments.audit_trail,
        collected_key.started_at,
    );
    assert!(run_complete(
        &collected_key,
        &[
            &key_service_check,
            &key_timings_check,
            &key_reviews_check,
            &key_audit_check,
        ]
    ));
    let key_receipt_json = serde_json::to_string(&collected_key.receipt).unwrap();
    let key_bundle_json =
        serde_json::to_string(&portable::export("northwind", &key_service_check).unwrap()).unwrap();
    assert!(!key_receipt_json.contains(API_KEY));
    assert!(!key_bundle_json.contains(API_KEY));

    // Mode B: Scoped OAuth in EU region (core token + isolated audit token).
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
    assert_eq!(
        collected_oauth.receipt.assessments.incident_timings.outcome,
        Outcome::Passed
    );
    assert_eq!(
        collected_oauth
            .receipt
            .assessments
            .post_incident_reviews
            .outcome,
        Outcome::Passed
    );
    assert_eq!(
        collected_oauth.receipt.assessments.audit_trail.outcome,
        Outcome::Passed
    );
    assert_eq!(fake.token_hits(), 3);
    let oauth_receipt_json = serde_json::to_string(&collected_oauth.receipt).unwrap();
    assert!(!oauth_receipt_json.contains(CLIENT_SECRET));
    assert!(!oauth_receipt_json.contains(ACCESS_TOKEN));
    assert!(!oauth_receipt_json.contains(REVIEWS_ACCESS_TOKEN));
    assert!(!oauth_receipt_json.contains(AUDIT_ACCESS_TOKEN));

    // Missing scope on /oncalls marks run_complete == false and health Degraded(MissingPermission).
    fake.set(
        ONCALLS_FIRST_PAGE,
        vec![Page::pd_error(
            StatusCode::FORBIDDEN,
            2010,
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
    assert_eq!(
        unreadable.receipt.assessments.incident_timings.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        unreadable.receipt.assessments.post_incident_reviews.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        unreadable.receipt.assessments.audit_trail.outcome,
        Outcome::InsufficientEvidence
    );

    assert!(fake.hits(SERVICES_FIRST_PAGE) >= 1);
    assert!(fake.hits(POLICIES_FIRST_PAGE) >= 1);
    assert!(fake.hits(SCHEDULES_FIRST_PAGE) >= 1);
    assert!(fake.hits(USERS_FIRST_PAGE) >= 1);
    assert!(fake.hits(INCIDENTS_FIRST_PAGE) >= 1);
    assert!(fake.hits(REVIEWS_FIRST_PAGE) >= 1);
    assert!(fake.hits(ACTION_ITEMS_FIRST_PAGE) >= 1);
    assert!(fake.hits(AUDIT_RECORDS_FIRST_PAGE) >= 1);
}

#[tokio::test]
async fn observe_handles_revoked_api_key_oauth_scope_denial_and_rate_limit_backoff() {
    let fake = FakePagerduty::start().await;
    fake.refuse_auth();
    let settings = RuleSettings::defaults();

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
    assert_eq!(
        revoked.receipt.inputs.incidents_error,
        Some(SourceError::Authentication)
    );
    assert_eq!(
        revoked.receipt.inputs.audit_records_error,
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
    assert_eq!(scope_denied.receipt.inputs.missing_scopes.len(), 8);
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
        escalation_level: Some(1),
        schedule_id: Some("SCHED-GONE".to_owned()),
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

fn sample_incident(
    id: &str,
    status: &str,
    urgency: &str,
    created_at: DateTime<Utc>,
    log_acknowledged_at: Option<DateTime<Utc>>,
    resolved_at: Option<DateTime<Utc>>,
) -> Incident {
    Incident {
        id: id.to_owned(),
        incident_number: Some(10),
        title: Some(format!("Incident {id}")),
        summary: Some(format!("Incident {id}")),
        status: status.to_owned(),
        urgency: urgency.to_owned(),
        priority_name: None,
        priority_summary: None,
        service_id: Some("PSVC1".to_owned()),
        service_summary: Some("Checkout API".to_owned()),
        created_at,
        resolved_at,
        acknowledgements: Vec::new(),
        log_acknowledged_at,
        log_resolved_at: None,
    }
}

#[test]
fn test_settings_lookback_bounds_and_priority_normalization() {
    assert!(INCIDENT_LOOKBACK_DAYS.accepts(&ParamValue::Days { days: 1 }));
    assert!(INCIDENT_LOOKBACK_DAYS.accepts(&ParamValue::Days { days: 30 }));
    assert!(INCIDENT_LOOKBACK_DAYS.accepts(&ParamValue::Days { days: 180 }));
    assert!(!INCIDENT_LOOKBACK_DAYS.accepts(&ParamValue::Days { days: 0 }));
    assert!(!INCIDENT_LOOKBACK_DAYS.accepts(&ParamValue::Days { days: 181 }));
    assert!(!INCIDENT_LOOKBACK_DAYS.accepts(&ParamValue::Days { days: 365 }));

    assert_eq!(PARAMETER_INPUTS.len(), 2);
    for entry in PARAMETER_INPUTS {
        assert_eq!(entry.key, INCIDENT_LOOKBACK_DAYS.key);
        let bounds = entry.input.bounds.unwrap();
        assert_eq!(bounds.min, 1);
        assert_eq!(bounds.max, Some(180));
    }

    assert_eq!(
        normalize_priority_names(&[
            " P1 ".to_owned(),
            "sev1".to_owned(),
            "p1".to_owned(),
            "SEV1".to_owned(),
            "   ".to_owned(),
        ]),
        vec!["p1".to_owned(), "sev1".to_owned()]
    );
    let normalized_param = MAJOR_INCIDENT_PRIORITIES.normalized(ParamValue::Names {
        names: vec![" P2 ".to_owned(), "P1".to_owned(), "p2".to_owned()],
    });
    assert_eq!(
        normalized_param,
        ParamValue::Names {
            names: vec!["p1".to_owned(), "p2".to_owned()],
        }
    );
}

#[test]
fn rule2_incident_timings_evaluates_recorded_open_missing_zero_impossible_and_replays() {
    let now = sample_time();
    let rule_settings = RuleSettings::defaults();
    let timings_settings = &rule_settings.incident_timings;

    // 1. Zero incidents in verified complete listing -> Passed.
    let mut zero_inputs = Inputs::empty(now);
    zero_inputs.window_from = Some(now - ChronoDuration::days(30));
    let (zero_assessment, _) = evaluate_incident_timings(&zero_inputs, timings_settings);
    assert_eq!(zero_assessment.outcome, Outcome::Passed);
    assert_eq!(zero_assessment.coverage, CoverageState::Complete);
    assert_eq!(zero_assessment.total_incidents, 0);
    let zero_check = incident_timings_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &zero_inputs,
        &zero_assessment,
        timings_settings,
        now,
    );
    assert!(
        zero_check
            .observations()
            .iter()
            .any(|o| o.detail.contains("0 incidents occurred"))
    );
    let zero_verified = portable::export("northwind", &zero_check)
        .unwrap()
        .replay_judged(RULES, &JUDGES)
        .unwrap();
    assert_eq!(zero_verified.outcome, ContractOutcome::Passed);

    // 2. Mix of resolved (with log_acknowledged_at + log_resolved_at fallback), open acknowledged
    //    (with inline acknowledgement), and open triggered -> Passed.
    let mut pass_inputs = Inputs::empty(now);
    pass_inputs.window_from = Some(now - ChronoDuration::days(30));
    let t0 = now - ChronoDuration::hours(4);
    let mut resolved = sample_incident(
        "INC-RES",
        "resolved",
        "high",
        t0,
        Some(t0 + ChronoDuration::minutes(3)),
        None,
    );
    resolved.log_resolved_at = Some(t0 + ChronoDuration::minutes(40));
    let mut open_ack = sample_incident(
        "INC-ACK",
        "acknowledged",
        "low",
        t0 + ChronoDuration::hours(1),
        None,
        None,
    );
    open_ack.acknowledgements = vec![IncidentAcknowledgement {
        at: t0 + ChronoDuration::hours(1) + ChronoDuration::minutes(2),
    }];
    let open_trig = sample_incident(
        "INC-TRIG",
        "triggered",
        "low",
        t0 + ChronoDuration::hours(2),
        None,
        None,
    );
    pass_inputs.incidents = vec![resolved, open_ack, open_trig];
    let (pass_assessment, _) = evaluate_incident_timings(&pass_inputs, timings_settings);
    assert_eq!(pass_assessment.outcome, Outcome::Passed);
    assert_eq!(pass_assessment.recorded_resolved, 1);
    assert_eq!(pass_assessment.open_acknowledged, 1);
    assert_eq!(pass_assessment.open_unacknowledged, 1);
    assert_eq!(pass_assessment.missing_lifecycle_timestamps, 0);
    assert_eq!(
        pass_assessment.incidents[0].time_to_acknowledge_seconds,
        Some(180)
    );
    assert_eq!(
        pass_assessment.incidents[0].time_to_resolve_seconds,
        Some(2400)
    );
    let pass_check = incident_timings_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &pass_inputs,
        &pass_assessment,
        timings_settings,
        now,
    );
    let pass_bundle = portable::export("northwind", &pass_check).unwrap();
    assert_eq!(
        pass_bundle.replay_judged(RULES, &JUDGES).unwrap().outcome,
        ContractOutcome::Passed
    );

    // 3. Resolved missing ack AND acknowledged missing ack -> Failed.
    let mut fail_inputs = Inputs::empty(now);
    fail_inputs.window_from = Some(now - ChronoDuration::days(30));
    fail_inputs.incidents = vec![
        sample_incident(
            "INC-NO-ACK",
            "resolved",
            "high",
            t0,
            None,
            Some(t0 + ChronoDuration::minutes(20)),
        ),
        sample_incident("INC-ACK-NO-TS", "acknowledged", "low", t0, None, None),
    ];
    let (fail_assessment, _) = evaluate_incident_timings(&fail_inputs, timings_settings);
    assert_eq!(fail_assessment.outcome, Outcome::Failed);
    assert_eq!(fail_assessment.missing_lifecycle_timestamps, 2);
    assert!(
        fail_assessment
            .incidents
            .iter()
            .all(|row| row.timing_status == IncidentTimingStatus::MissingLifecycleTimestamps)
    );
    let fail_check = incident_timings_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &fail_inputs,
        &fail_assessment,
        timings_settings,
        now,
    );
    let mut tampered = portable::export("northwind", &fail_check).unwrap();
    assert_eq!(
        tampered.replay_judged(RULES, &JUDGES).unwrap().outcome,
        ContractOutcome::Failed
    );
    // Out-of-bounds lookback days tampering is rejected by judge_incident_timings.
    tampered.record["settings"][0]["state"] = json!("operator");
    tampered.record["settings"][0]["value"] = json!({"kind": "days", "days": 200});
    assert!(tampered.replay_judged(RULES, &JUDGES).is_err());

    // 4. Impossible timestamp ordering (res < ack) -> InsufficientEvidence (SourceUnavailable).
    let mut impossible_inputs = Inputs::empty(now);
    impossible_inputs.window_from = Some(now - ChronoDuration::days(30));
    impossible_inputs.incidents = vec![sample_incident(
        "INC-BAD-ORDER",
        "resolved",
        "high",
        t0,
        Some(t0 + ChronoDuration::minutes(20)),
        Some(t0 + ChronoDuration::minutes(10)),
    )];
    let (impossible, _) = evaluate_incident_timings(&impossible_inputs, timings_settings);
    assert_eq!(impossible.outcome, Outcome::InsufficientEvidence);
    assert_eq!(impossible.coverage, CoverageState::Partial);
    assert_eq!(
        impossible.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    let impossible_check = incident_timings_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &impossible_inputs,
        &impossible,
        timings_settings,
        now,
    );
    assert_eq!(
        portable::export("northwind", &impossible_check)
            .unwrap()
            .replay_judged(RULES, &JUDGES)
            .unwrap()
            .outcome,
        ContractOutcome::InsufficientEvidence
    );

    // 5. Unknown incident status -> InsufficientEvidence (SourceUnavailable).
    let mut unknown_status = Inputs::empty(now);
    unknown_status.window_from = Some(now - ChronoDuration::days(30));
    unknown_status.incidents = vec![sample_incident(
        "INC-UNK", "archived", "high", t0, None, None,
    )];
    let (unk_assessment, _) = evaluate_incident_timings(&unknown_status, timings_settings);
    assert_eq!(unk_assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        unk_assessment.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );

    // 6. Replay with wider lookback than fetched window fails closed (PaginationGap).
    let wider_settings = Settings::defaults(INCIDENT_TIMINGS_PARAMETERS.parameters).with_for(
        INCIDENT_TIMINGS_PARAMETERS.parameters,
        INCIDENT_LOOKBACK_DAYS.key,
        ParamValue::Days { days: 90 },
    );
    let (wider_assessment, _) = evaluate_incident_timings(&pass_inputs, &wider_settings);
    assert_eq!(wider_assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        wider_assessment.coverage_reasons,
        vec![CoverageReason::PaginationGap]
    );
}

#[test]
fn rule3_post_incident_reviews_checks_priorities_followups_integrity_and_plan_gating() {
    let now = sample_time();
    let t0 = now - ChronoDuration::hours(6);
    let default_settings = RuleSettings::defaults().post_incident_reviews;

    // 1. Default urgency == "high": resolved high-urgency incident with NO review -> Failed
    //    (Acceptance #1 "unreviewed major incident"). Low-urgency resolved incident ignored.
    let mut unreviewed = Inputs::empty(now);
    unreviewed.window_from = Some(now - ChronoDuration::days(30));
    unreviewed.incidents = vec![
        sample_incident(
            "INC-MAJOR",
            "resolved",
            "high",
            t0,
            Some(t0 + ChronoDuration::minutes(2)),
            Some(t0 + ChronoDuration::minutes(30)),
        ),
        sample_incident(
            "INC-MINOR",
            "resolved",
            "low",
            t0,
            Some(t0 + ChronoDuration::minutes(2)),
            Some(t0 + ChronoDuration::minutes(30)),
        ),
    ];
    let (missing_assessment, _) = evaluate_post_incident_reviews(&unreviewed, &default_settings);
    assert_eq!(missing_assessment.outcome, Outcome::Failed);
    assert_eq!(missing_assessment.major_incidents, 1);
    assert_eq!(missing_assessment.missing_reviews, 1);
    assert_eq!(
        missing_assessment.incidents[0].status,
        ReviewCheckStatus::MissingReview
    );

    // Confirmed-empty major_incident_priorities (State::None) also uses urgency == "high".
    let empty_prio_settings = Settings::defaults(POST_INCIDENT_REVIEWS_PARAMETERS.parameters)
        .with_for(
            POST_INCIDENT_REVIEWS_PARAMETERS.parameters,
            MAJOR_INCIDENT_PRIORITIES.key,
            ParamValue::Names { names: vec![] },
        );
    assert_eq!(
        empty_prio_settings
            .get(MAJOR_INCIDENT_PRIORITIES.key)
            .unwrap()
            .state,
        SettingState::None
    );
    let (empty_prio_assessment, _) =
        evaluate_post_incident_reviews(&unreviewed, &empty_prio_settings);
    assert_eq!(empty_prio_assessment.outcome, Outcome::Failed);
    assert_eq!(empty_prio_assessment.missing_reviews, 1);

    // 2. Completed review with incomplete ActionItem (status == "incomplete") -> Failed.
    let mut incomplete_item_inputs = unreviewed.clone();
    incomplete_item_inputs.incident_reviews = vec![IncidentReview {
        id: "REV-1".to_owned(),
        incident_id: "INC-MAJOR".to_owned(),
        status: "completed".to_owned(),
        completed_at: Some(t0 + ChronoDuration::hours(2)),
        action_item_count: 1,
        completed_action_item_count: 1,
    }];
    incomplete_item_inputs.action_items = vec![ActionItem {
        id: "AI-1".to_owned(),
        incident_id: "INC-MAJOR".to_owned(),
        status: "incomplete".to_owned(),
        // Even if completed_at were present, status == "incomplete" MUST fail!
        completed_at: Some(t0 + ChronoDuration::hours(2)),
    }];
    let (followup_fail, _) =
        evaluate_post_incident_reviews(&incomplete_item_inputs, &default_settings);
    assert_eq!(followup_fail.outcome, Outcome::Failed);
    assert_eq!(followup_fail.incomplete_follow_ups, 1);
    assert_eq!(
        followup_fail.incidents[0].status,
        ReviewCheckStatus::FollowUpsIncomplete
    );

    // 3. Custom major_incident_priorities with priority.summary fallback when priority.name is None.
    let mut custom_prio_inputs = Inputs::empty(now);
    custom_prio_inputs.window_from = Some(now - ChronoDuration::days(30));
    let mut inc_summary_fallback = sample_incident(
        "INC-SEV1",
        "resolved",
        "low",
        t0,
        Some(t0 + ChronoDuration::minutes(2)),
        Some(t0 + ChronoDuration::minutes(30)),
    );
    inc_summary_fallback.priority_name = None;
    inc_summary_fallback.priority_summary = Some("SEV1".to_owned());
    let mut inc_high_p3 = sample_incident(
        "INC-P3",
        "resolved",
        "high",
        t0,
        Some(t0 + ChronoDuration::minutes(2)),
        Some(t0 + ChronoDuration::minutes(30)),
    );
    inc_high_p3.priority_name = Some("P3".to_owned());
    custom_prio_inputs.incidents = vec![inc_summary_fallback, inc_high_p3];
    custom_prio_inputs.incident_reviews = vec![IncidentReview {
        id: "REV-SEV1".to_owned(),
        incident_id: "INC-SEV1".to_owned(),
        status: "completed".to_owned(),
        completed_at: Some(t0 + ChronoDuration::hours(2)),
        action_item_count: 1,
        completed_action_item_count: 1,
    }];
    custom_prio_inputs.action_items = vec![ActionItem {
        id: "AI-SEV1".to_owned(),
        incident_id: "INC-SEV1".to_owned(),
        status: "completed".to_owned(),
        completed_at: Some(t0 + ChronoDuration::hours(2)),
    }];
    let custom_settings = Settings::defaults(POST_INCIDENT_REVIEWS_PARAMETERS.parameters).with_for(
        POST_INCIDENT_REVIEWS_PARAMETERS.parameters,
        MAJOR_INCIDENT_PRIORITIES.key,
        ParamValue::Names {
            names: vec![" P1 ".to_owned(), "sev1".to_owned()],
        },
    );
    let (custom_pass, _) = evaluate_post_incident_reviews(&custom_prio_inputs, &custom_settings);
    assert_eq!(custom_pass.outcome, Outcome::Passed);
    assert_eq!(custom_pass.major_incidents, 1);
    assert_eq!(custom_pass.completed_reviews, 1);
    assert_eq!(custom_pass.incidents[0].incident_id, "INC-SEV1");
    let custom_check = post_incident_reviews_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &custom_prio_inputs,
        &custom_pass,
        &custom_settings,
        now,
    );
    let mut custom_bundle = portable::export("northwind", &custom_check).unwrap();
    assert_eq!(
        custom_bundle.replay_judged(RULES, &JUDGES).unwrap().outcome,
        ContractOutcome::Passed
    );
    // Tampering with un-normalized uppercase priority name fails judge conformance.
    custom_bundle.record["settings"][1]["value"] = json!({"kind": "names", "names": ["SEV1"]});
    assert!(custom_bundle.replay_judged(RULES, &JUDGES).is_err());

    // 4. Integrity checks: impossible count (completed > total), unknown review status, duplicate
    //    conflicting reviews -> InsufficientEvidence (SourceUnavailable).
    let mut impossible_counts = unreviewed.clone();
    impossible_counts.incident_reviews = vec![IncidentReview {
        id: "REV-BAD-COUNT".to_owned(),
        incident_id: "INC-MAJOR".to_owned(),
        status: "completed".to_owned(),
        completed_at: Some(t0 + ChronoDuration::hours(2)),
        action_item_count: 1,
        completed_action_item_count: 2,
    }];
    let (bad_count_eval, _) = evaluate_post_incident_reviews(&impossible_counts, &default_settings);
    assert_eq!(bad_count_eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        bad_count_eval.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );

    let mut unknown_rev_status = unreviewed.clone();
    unknown_rev_status.incident_reviews = vec![IncidentReview {
        id: "REV-BAD-STATUS".to_owned(),
        incident_id: "INC-MAJOR".to_owned(),
        status: "cancelled".to_owned(),
        completed_at: None,
        action_item_count: 0,
        completed_action_item_count: 0,
    }];
    let (bad_status_eval, _) =
        evaluate_post_incident_reviews(&unknown_rev_status, &default_settings);
    assert_eq!(bad_status_eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        bad_status_eval.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );

    let mut duplicate_reviews = unreviewed.clone();
    duplicate_reviews.incident_reviews = vec![
        IncidentReview {
            id: "REV-A".to_owned(),
            incident_id: "INC-MAJOR".to_owned(),
            status: "completed".to_owned(),
            completed_at: Some(t0 + ChronoDuration::hours(2)),
            action_item_count: 0,
            completed_action_item_count: 0,
        },
        IncidentReview {
            id: "REV-B".to_owned(),
            incident_id: "INC-MAJOR".to_owned(),
            status: "started".to_owned(),
            completed_at: None,
            action_item_count: 0,
            completed_action_item_count: 0,
        },
    ];
    let (dup_eval, _) = evaluate_post_incident_reviews(&duplicate_reviews, &default_settings);
    assert_eq!(dup_eval.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        dup_eval.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );

    // 5. Plan-gated PIR -> InsufficientEvidence + OutOfLicence + explicit "not on this plan" text.
    let mut plan_gated = unreviewed;
    plan_gated.reviews_error = Some(SourceError::PlanNotIncluded);
    plan_gated.action_items_error = Some(SourceError::PlanNotIncluded);
    let (gated_eval, _) = evaluate_post_incident_reviews(&plan_gated, &default_settings);
    assert_eq!(gated_eval.outcome, Outcome::InsufficientEvidence);
    assert!(gated_eval.plan_gated);
    assert_eq!(
        gated_eval.coverage_reasons,
        vec![CoverageReason::OutOfLicence]
    );
    let gated_check = post_incident_reviews_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &plan_gated,
        &gated_eval,
        &default_settings,
        now,
    );
    assert!(gated_check.observations().iter().any(|o| {
        o.detail
            .contains("Post-incident reviews are not on this PagerDuty plan.")
    }));
    assert_eq!(
        portable::export("northwind", &gated_check)
            .unwrap()
            .replay_judged(RULES, &JUDGES)
            .unwrap()
            .outcome,
        ContractOutcome::InsufficientEvidence
    );
}

#[tokio::test]
async fn rule4_audit_trail_plan_gating_and_oauth_isolated_scope_behavior() {
    let now = Utc::now();
    let settings = RuleSettings::defaults();

    // 1. Free-tier plan-gated PIR and Audit Trail: Checks 1-2 pass, Checks 3-4 are
    //    InsufficientEvidence(OutOfLicence) stating "not on this PagerDuty plan.", health stays
    //    Verified (None reason), and run_complete == true!
    let fake_free = FakePagerduty::start().await;
    fake_free.serve_plan_gated_free_tier(now);
    let (_key_dir, key_path) = api_key_file();
    let key_config = Config::fixture_api_key(
        "northwind",
        Region::Us,
        Some("northwind"),
        fake_free.origin.clone(),
        key_path,
    );
    let free_run = observe(&key_config, &settings, deadline_in(10)).await;
    assert_eq!(free_run.failure, None);
    assert_eq!(free_run.health.state, HealthState::Verified);
    assert_eq!(free_run.health.reason, None);
    assert_eq!(
        free_run
            .receipt
            .assessments
            .post_incident_reviews
            .coverage_reasons,
        vec![CoverageReason::OutOfLicence]
    );
    assert_eq!(
        free_run.receipt.assessments.audit_trail.coverage_reasons,
        vec![CoverageReason::OutOfLicence]
    );
    assert_eq!(
        free_run.receipt.assessments.service_coverage.outcome,
        Outcome::Passed
    );
    assert_eq!(
        free_run.receipt.assessments.incident_timings.outcome,
        Outcome::Passed
    );
    assert_eq!(
        free_run.receipt.assessments.post_incident_reviews.outcome,
        Outcome::InsufficientEvidence
    );
    assert!(
        free_run
            .receipt
            .assessments
            .post_incident_reviews
            .plan_gated
    );
    assert_eq!(
        free_run.receipt.assessments.audit_trail.outcome,
        Outcome::InsufficientEvidence
    );
    assert!(free_run.receipt.assessments.audit_trail.plan_gated);
    assert!(
        free_run
            .receipt
            .assessments
            .audit_trail
            .summary
            .contains("Audit trail is not on this PagerDuty plan.")
    );
    let free_checks = [
        service_coverage_result(
            "northwind",
            &key_config.target_id(),
            &key_config.target_name(),
            &free_run.receipt.inputs,
            &free_run.receipt.assessments.service_coverage,
            free_run.started_at,
        ),
        incident_timings_result(
            "northwind",
            &key_config.target_id(),
            &key_config.target_name(),
            &free_run.receipt.inputs,
            &free_run.receipt.assessments.incident_timings,
            &free_run.settings.incident_timings,
            free_run.started_at,
        ),
        post_incident_reviews_result(
            "northwind",
            &key_config.target_id(),
            &key_config.target_name(),
            &free_run.receipt.inputs,
            &free_run.receipt.assessments.post_incident_reviews,
            &free_run.settings.post_incident_reviews,
            free_run.started_at,
        ),
        audit_trail_result(
            "northwind",
            &key_config.target_id(),
            &key_config.target_name(),
            &free_run.receipt.inputs,
            &free_run.receipt.assessments.audit_trail,
            free_run.started_at,
        ),
    ];
    assert!(run_complete(
        &free_run,
        &[
            &free_checks[0],
            &free_checks[1],
            &free_checks[2],
            &free_checks[3],
        ]
    ));
    for check in &free_checks {
        portable::export("northwind", check)
            .unwrap()
            .replay_judged(RULES, &JUDGES)
            .unwrap();
    }

    // 2. OAuth app holding ONLY the 7 core IAN-568 scopes (missing optional audit_records.read):
    //    Checks 1-3 complete & pass, Check 4 is InsufficientEvidence(MissingPermission), health is
    //    Degraded(MissingPermission), and run_complete == false!
    let fake_oauth = FakePagerduty::start().await;
    fake_oauth.serve_all_covered(now);
    fake_oauth.deny_audit_scope();
    let (_sec_dir, sec_path) = client_secret_file();
    let oauth_config = Config::fixture_oauth(
        "northwind",
        Region::Us,
        "northwind",
        fake_oauth.origin.clone(),
        fake_oauth.origin.clone(),
        CLIENT_ID,
        sec_path,
    );
    let partial_oauth = observe(&oauth_config, &settings, deadline_in(10)).await;
    assert_eq!(partial_oauth.failure, None);
    assert_eq!(partial_oauth.health.state, HealthState::Degraded);
    assert_eq!(
        partial_oauth.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    assert_eq!(
        partial_oauth.receipt.inputs.missing_scopes,
        vec![SCOPE_AUDIT_RECORDS.to_owned()]
    );
    assert_eq!(
        partial_oauth.receipt.assessments.service_coverage.outcome,
        Outcome::Passed
    );
    assert_eq!(
        partial_oauth.receipt.assessments.incident_timings.outcome,
        Outcome::Passed
    );
    assert_eq!(
        partial_oauth
            .receipt
            .assessments
            .post_incident_reviews
            .outcome,
        Outcome::Passed
    );
    assert_eq!(
        partial_oauth.receipt.assessments.audit_trail.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        partial_oauth
            .receipt
            .assessments
            .audit_trail
            .coverage_reasons,
        vec![CoverageReason::MissingPermission]
    );
    let oauth_audit_check = audit_trail_result(
        "northwind",
        &oauth_config.target_id(),
        &oauth_config.target_name(),
        &partial_oauth.receipt.inputs,
        &partial_oauth.receipt.assessments.audit_trail,
        partial_oauth.started_at,
    );
    assert!(!run_complete(&partial_oauth, &[&oauth_audit_check]));

    // 3. Multi-page cursor audit records & offline replay.
    let mut audit_inputs = Inputs::empty(now);
    audit_inputs.audit_records = vec![
        AuditRecord {
            id: "A1".to_owned(),
            execution_time: now - ChronoDuration::hours(2),
        },
        AuditRecord {
            id: "A2".to_owned(),
            execution_time: now - ChronoDuration::minutes(15),
        },
    ];
    let (audit_pass, _) = evaluate_audit_trail(&audit_inputs);
    assert_eq!(audit_pass.outcome, Outcome::Passed);
    assert_eq!(audit_pass.record_count, 2);
    assert_eq!(
        audit_pass.latest_execution_time,
        Some(now - ChronoDuration::minutes(15))
    );
    let audit_check = audit_trail_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &audit_inputs,
        &audit_pass,
        now,
    );
    let mut audit_bundle = portable::export("northwind", &audit_check).unwrap();
    assert_eq!(
        audit_bundle.replay_judged(RULES, &JUDGES).unwrap().outcome,
        ContractOutcome::Passed
    );
    audit_bundle.record["outcome"] = json!("insufficient_evidence");
    assert!(audit_bundle.replay_judged(RULES, &JUDGES).is_err());
}

#[tokio::test]
async fn client_incident_log_fanout_fallback_alias_query_params_and_deadline_expiry() {
    let now = Utc::now();
    let fake = FakePagerduty::start().await;
    fake.serve_all_covered(now);

    // Override PINC1 log entries to test defensive fallback alias "acknowledgement_log_entry" and
    // add an open acknowledged incident lacking inline acknowledgements (PINC3) plus triggered
    // incident (PINC4, which must NOT trigger a /log_entries call).
    let inc1_created = now - ChronoDuration::hours(5);
    let inc1_ack = inc1_created + ChronoDuration::minutes(6);
    let inc1_resolved = inc1_created + ChronoDuration::minutes(45);
    let inc3_created = now - ChronoDuration::hours(2);
    let inc3_ack = inc3_created + ChronoDuration::minutes(5);
    let inc4_created = now - ChronoDuration::hours(1);

    fake.set(
        INCIDENTS_FIRST_PAGE,
        vec![Page::ok(classic_page(
            "incidents",
            vec![
                incident_json(
                    "PINC1",
                    201,
                    "Alias log incident",
                    "resolved",
                    "high",
                    None,
                    Some(("PSVC1", "Checkout API")),
                    inc1_created,
                    None,
                    vec![],
                ),
                incident_json(
                    "PINC3",
                    202,
                    "Acked without inline acks",
                    "acknowledged",
                    "low",
                    None,
                    Some(("PSVC1", "Checkout API")),
                    inc3_created,
                    None,
                    vec![],
                ),
                incident_json(
                    "PINC4",
                    203,
                    "Triggered incident",
                    "triggered",
                    "low",
                    None,
                    Some(("PSVC1", "Checkout API")),
                    inc4_created,
                    None,
                    vec![],
                ),
            ],
            false,
            Some(3),
        ))],
    );
    fake.set(
        &log_entries_first_page("PINC1"),
        vec![Page::ok(classic_page(
            "log_entries",
            vec![
                log_entry_json("L1", "acknowledgement_log_entry", inc1_ack),
                log_entry_json("L2", "resolve_log_entry", inc1_resolved),
            ],
            false,
            Some(2),
        ))],
    );
    fake.set(
        &log_entries_first_page("PINC3"),
        vec![Page::ok(classic_page(
            "log_entries",
            vec![log_entry_json("L3", "acknowledge_log_entry", inc3_ack)],
            false,
            Some(1),
        ))],
    );
    // Multi-page cursor audit records.
    fake.set(
        AUDIT_RECORDS_FIRST_PAGE,
        vec![Page::ok(cursor_page(
            "records",
            vec![audit_record_json(
                "PA1",
                now - ChronoDuration::hours(2),
                "user.create",
                None,
            )],
            None,
            Some("audit-cur-2"),
        ))],
    );
    fake.set(
        "/audit/records?limit=100&cursor=audit-cur-2",
        vec![Page::ok(cursor_page(
            "records",
            vec![audit_record_json(
                "PA2",
                now - ChronoDuration::minutes(10),
                "user.update",
                None,
            )],
            None,
            None,
        ))],
    );

    let (_sec_dir, sec_path) = client_secret_file();
    let config = Config::fixture_oauth(
        "northwind",
        Region::Us,
        "northwind",
        fake.origin.clone(),
        fake.origin.clone(),
        CLIENT_ID,
        sec_path,
    );
    let custom_settings = RuleSettings {
        incident_timings: Settings::defaults(INCIDENT_TIMINGS_PARAMETERS.parameters).with_for(
            INCIDENT_TIMINGS_PARAMETERS.parameters,
            INCIDENT_LOOKBACK_DAYS.key,
            ParamValue::Days { days: 7 },
        ),
        post_incident_reviews: Settings::defaults(POST_INCIDENT_REVIEWS_PARAMETERS.parameters)
            .with_for(
                POST_INCIDENT_REVIEWS_PARAMETERS.parameters,
                INCIDENT_LOOKBACK_DAYS.key,
                ParamValue::Days { days: 14 },
            ),
    };

    let collected = observe(&config, &custom_settings, deadline_in(10)).await;
    assert_eq!(
        collected.receipt.assessments.incident_timings.outcome,
        Outcome::Passed
    );
    assert_eq!(
        collected
            .receipt
            .assessments
            .incident_timings
            .recorded_resolved,
        1
    );
    assert_eq!(
        collected
            .receipt
            .assessments
            .incident_timings
            .open_acknowledged,
        1
    );
    assert_eq!(
        collected
            .receipt
            .assessments
            .incident_timings
            .open_unacknowledged,
        1
    );
    assert_eq!(collected.receipt.assessments.audit_trail.record_count, 2);

    // Verify PINC4 (triggered) did NOT fetch log_entries, while PINC1 & PINC3 did.
    assert_eq!(fake.hits(&log_entries_first_page("PINC1")), 1);
    assert_eq!(fake.hits(&log_entries_first_page("PINC3")), 1);
    assert_eq!(fake.hits(&log_entries_first_page("PINC4")), 0);

    // Verify query parameters and isolated OAuth bearer token on /audit/records.
    let requests = fake.requests();
    let incidents_req = requests
        .iter()
        .find(|(path, _)| path.starts_with("/incidents?"))
        .unwrap();
    assert!(incidents_req.0.contains("time_zone=UTC"));
    assert!(incidents_req.0.contains("since="));
    assert!(incidents_req.0.contains("until="));
    assert_eq!(incidents_req.1, format!("Bearer {ACCESS_TOKEN}"));
    let reviews_req = requests
        .iter()
        .find(|(path, _)| path.starts_with("/incidents/reviews?"))
        .unwrap();
    assert!(reviews_req.0.contains("created_since="));
    assert_eq!(reviews_req.1, format!("Bearer {REVIEWS_ACCESS_TOKEN}"));
    let audit_req = requests
        .iter()
        .find(|(path, _)| path.starts_with("/audit/records?"))
        .unwrap();
    assert_eq!(audit_req.1, format!("Bearer {AUDIT_ACCESS_TOKEN}"));

    // Verify path traversal incident ID is refused cleanly by client.
    let client = PagerdutyClient::new(fake.origin.clone(), fake.origin.clone()).unwrap();
    let auth = AuthHeader::from_api_key(&SecretValue::new(API_KEY).unwrap()).unwrap();
    let bad_id_logs = client
        .incident_log_entries(&auth, "../services", deadline_in(5))
        .await;
    assert_eq!(bad_id_logs.error, Some(SourceError::InvalidResponse));

    // Verify deadline expiration mid-fan-out sets incident_logs_error = Unavailable while
    // incidents_error remains None -> Rule 2 fails closed as InsufficientEvidence (never assuming
    // unacknowledged!).
    let fake_timeout = FakePagerduty::start().await;
    fake_timeout.serve_all_covered(now);
    fake_timeout.set(
        &log_entries_first_page("PINC1"),
        vec![
            Page::ok(classic_page(
                "log_entries",
                vec![log_entry_json("L1", "acknowledge_log_entry", inc1_ack)],
                false,
                Some(1),
            ))
            .with_delay(Duration::from_millis(1200)),
        ],
    );
    let (_key_dir, key_path) = api_key_file();
    let timeout_config = Config::fixture_api_key(
        "northwind",
        Region::Us,
        Some("northwind"),
        fake_timeout.origin.clone(),
        key_path,
    );
    let short_deadline = tokio::time::Instant::now() + Duration::from_millis(600);
    let timed_out = observe(&timeout_config, &RuleSettings::defaults(), short_deadline).await;
    assert_eq!(timed_out.receipt.inputs.incidents_error, None);
    assert_eq!(
        timed_out.receipt.inputs.incident_logs_error,
        Some(SourceError::Unavailable)
    );
    assert_eq!(
        timed_out.receipt.assessments.incident_timings.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        timed_out
            .receipt
            .assessments
            .incident_timings
            .coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
}

#[test]
fn large_incidents_and_reviews_trim_within_portable_max_bytes_and_replay_offline() {
    let now = sample_time();
    let settings = RuleSettings::defaults();
    let mut inputs = Inputs::empty(now);
    inputs.window_from = Some(now - ChronoDuration::days(30));

    // 350 resolved high-urgency incidents: 3 failing (missing ack + missing review) plus 347
    // passing with completed reviews and action items -> well over 64 KiB untrimmed.
    for idx in 0..350u32 {
        let failing = idx >= 347;
        let created = now - ChronoDuration::hours(i64::from(idx) + 2);
        let ack = (!failing).then(|| created + ChronoDuration::minutes(3));
        let resolved = created + ChronoDuration::minutes(30);
        let id = format!("PINC-{idx:04}");
        let mut incident = sample_incident(&id, "resolved", "high", created, ack, Some(resolved));
        incident.incident_number = Some(u64::from(idx) + 1);
        incident.title = Some(format!(
            "Production Checkout Latency Incident Number {idx:04} with detailed telemetry payload"
        ));
        inputs.incidents.push(incident);

        if !failing {
            inputs.incident_reviews.push(IncidentReview {
                id: format!("PRVW-{idx:04}"),
                incident_id: id.clone(),
                status: "completed".to_owned(),
                completed_at: Some(resolved + ChronoDuration::hours(1)),
                action_item_count: 1,
                completed_action_item_count: 1,
            });
            inputs.action_items.push(ActionItem {
                id: format!("PAI-{idx:04}"),
                incident_id: id,
                status: "completed".to_owned(),
                completed_at: Some(resolved + ChronoDuration::minutes(45)),
            });
        }
    }

    let receipt = Receipt::new(inputs, &settings);
    assert_eq!(receipt.replay(&settings), receipt.assessments);
    assert_eq!(
        receipt.assessments.incident_timings.outcome,
        Outcome::Failed
    );
    assert_eq!(
        receipt
            .assessments
            .incident_timings
            .missing_lifecycle_timestamps,
        3
    );
    assert_eq!(
        receipt.assessments.post_incident_reviews.outcome,
        Outcome::Failed
    );
    assert_eq!(receipt.assessments.post_incident_reviews.missing_reviews, 3);

    let timings_check = incident_timings_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &receipt.inputs,
        &receipt.assessments.incident_timings,
        &settings.incident_timings,
        now,
    );
    assert!(portable::fits("northwind", &timings_check));
    let timings_bundle = portable::export("northwind", &timings_check).unwrap();
    assert!(serde_json::to_vec(&timings_bundle).unwrap().len() <= portable::MAX_BYTES);
    let timings_keys: Vec<&str> = timings_check
        .observations()
        .iter()
        .map(|o| o.key.as_str())
        .collect();
    assert!(timings_keys.contains(&"incidents-not-listed"));
    assert!(timings_keys.contains(&"incident-PINC-0347"));
    assert!(timings_keys.contains(&"incident-PINC-0348"));
    assert!(timings_keys.contains(&"incident-PINC-0349"));
    assert_eq!(
        timings_bundle
            .replay_judged(RULES, &JUDGES)
            .unwrap()
            .outcome,
        ContractOutcome::Failed
    );

    let reviews_check = post_incident_reviews_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &receipt.inputs,
        &receipt.assessments.post_incident_reviews,
        &settings.post_incident_reviews,
        now,
    );
    assert!(portable::fits("northwind", &reviews_check));
    let reviews_bundle = portable::export("northwind", &reviews_check).unwrap();
    assert!(serde_json::to_vec(&reviews_bundle).unwrap().len() <= portable::MAX_BYTES);
    let reviews_keys: Vec<&str> = reviews_check
        .observations()
        .iter()
        .map(|o| o.key.as_str())
        .collect();
    assert!(reviews_keys.contains(&"reviews-not-listed"));
    assert!(reviews_keys.contains(&"review-incident-PINC-0347"));
    assert!(reviews_keys.contains(&"review-incident-PINC-0348"));
    assert!(reviews_keys.contains(&"review-incident-PINC-0349"));
    assert_eq!(
        reviews_bundle
            .replay_judged(RULES, &JUDGES)
            .unwrap()
            .outcome,
        ContractOutcome::Failed
    );

    // Verify Rule 2, 3, 4 identities are all distinct and present in RULES & JUDGES.
    assert_eq!(RULES.len(), 4);
    assert_eq!(JUDGES.len(), 4);
    assert!(RULES.iter().any(|r| r.id == INCIDENT_TIMINGS.id));
    assert!(RULES.iter().any(|r| r.id == POST_INCIDENT_REVIEWS.id));
    assert!(RULES.iter().any(|r| r.id == AUDIT_TRAIL.id));
}

fn readdressed_bundle(check: &CheckResult, edit: impl FnOnce(&mut Value)) -> portable::Bundle {
    let mut bundle = portable::export("northwind", check).unwrap();
    edit(&mut bundle.record);
    bundle.record.sort_all_objects();
    let encoded = serde_json::to_vec(&bundle.record).unwrap();
    let digest = open_compliance_google_workspace::portable::digest(&encoded);
    let hex = digest.strip_prefix("sha256:").unwrap();
    bundle.check_id = format!("{}-{hex}", check.collection().rule.check_prefix);
    bundle
}

#[tokio::test]
async fn pagination_boundaries_and_path_segment_validation() {
    let fake = FakePagerduty::start().await;
    let client = PagerdutyClient::new(fake.origin.clone(), fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(5));
    let auth = AuthHeader::from_api_key(&SecretValue::new(API_KEY).unwrap()).unwrap();

    #[derive(serde::Deserialize)]
    struct SyntheticClassicPage {
        start: usize,
        count: usize,
        more: bool,
        #[serde(default)]
        total: Option<u64>,
    }

    let parse_classic = |bytes: &[u8]| -> Option<ClassicPage<usize>> {
        let page: SyntheticClassicPage = serde_json::from_slice(bytes).ok()?;
        let items = (page.start..page.start + page.count).collect();
        Some(ClassicPage {
            items,
            more: page.more,
            total: page.total,
        })
    };

    // 1. Exact 10,000-record classic ceiling (`total == 10_000`, `offset == 9900`,
    //    `page_len == 100`, `more == false`) succeeds cleanly.
    fake.set(
        "/services?limit=100&offset=0&total=true",
        vec![Page::ok(json!({
            "start": 0,
            "count": 9900,
            "more": true,
            "total": CLASSIC_PAGINATION_MAX_RECORDS,
        }))],
    );
    fake.set(
        "/services?limit=100&offset=9900&total=true",
        vec![Page::ok(json!({
            "start": 9900,
            "count": 100,
            "more": false,
            "total": CLASSIC_PAGINATION_MAX_RECORDS,
        }))],
    );
    let exact_ceiling = client
        .paginate_classic(
            "/services",
            &[],
            &auth,
            deadline_in(10),
            parse_classic,
            |item| Some(item.to_string()),
        )
        .await;
    assert_eq!(exact_ceiling.error, None);
    assert_eq!(
        exact_ceiling.items.len(),
        CLASSIC_PAGINATION_MAX_RECORDS as usize
    );

    // 2. `offset == 9900` + `page_len == 100` with `more == true` -> `next_offset == 10_000` ->
    //    `PaginationGap`.
    fake.set(
        "/services?limit=100&offset=9900&total=true",
        vec![Page::ok(json!({
            "start": 9900,
            "count": 100,
            "more": true,
            "total": CLASSIC_PAGINATION_MAX_RECORDS,
        }))],
    );
    let past_ceiling = client
        .paginate_classic(
            "/services",
            &[],
            &auth,
            deadline_in(10),
            parse_classic,
            |item| Some(item.to_string()),
        )
        .await;
    assert_eq!(past_ceiling.error, Some(SourceError::PaginationGap));

    // 3. Duplicate overlap across pages where `raw_count == total` (`2 + 2 == 4`) yet
    //    `deduped.len() == 3 < total` fails closed as `PaginationGap`.
    fake.set(
        "/services?limit=100&offset=0&total=true",
        vec![Page::ok(classic_page(
            "services",
            vec![
                service_json("S1", "Alpha", "active", Some("P1")),
                service_json("S2", "Beta", "active", Some("P1")),
            ],
            true,
            Some(4),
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
            Some(4),
        ))],
    );
    let dup_short = client.services(&auth, deadline_in(10)).await;
    assert_eq!(dup_short.error, Some(SourceError::PaginationGap));
    assert_eq!(dup_short.items.len(), 3);

    // 4. Cursor pagination: whitespace-only cursor and 3-step cycle (`c1 -> c2 -> c1`) both fail
    //    closed as `PaginationGap`.
    #[derive(serde::Deserialize)]
    struct CursorEnvelope {
        items: Vec<Value>,
        #[serde(default)]
        more: Option<bool>,
        #[serde(default)]
        next_cursor: Option<String>,
    }

    let parse_cursor = |bytes: &[u8]| -> Option<CursorPage<String>> {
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

    fake.set(
        "/incidents/reviews?limit=100",
        vec![Page::ok(cursor_page(
            "items",
            vec![json!({"id": "R1"})],
            Some(true),
            Some("   "),
        ))],
    );
    let whitespace_cursor = client
        .paginate_cursor(
            "/incidents/reviews",
            &[],
            &auth,
            deadline_in(10),
            parse_cursor,
            |id| Some(id.clone()),
        )
        .await;
    assert_eq!(whitespace_cursor.error, Some(SourceError::PaginationGap));

    fake.set(
        "/incidents/reviews?limit=100",
        vec![Page::ok(cursor_page(
            "items",
            vec![json!({"id": "R1"})],
            Some(true),
            Some("c1"),
        ))],
    );
    fake.set(
        "/incidents/reviews?limit=100&cursor=c1",
        vec![Page::ok(cursor_page(
            "items",
            vec![json!({"id": "R2"})],
            Some(true),
            Some("c2"),
        ))],
    );
    fake.set(
        "/incidents/reviews?limit=100&cursor=c2",
        vec![Page::ok(cursor_page(
            "items",
            vec![json!({"id": "R3"})],
            Some(true),
            Some("c1"),
        ))],
    );
    let three_step_cycle = client
        .paginate_cursor(
            "/incidents/reviews",
            &[],
            &auth,
            deadline_in(10),
            parse_cursor,
            |id| Some(id.clone()),
        )
        .await;
    assert_eq!(three_step_cycle.error, Some(SourceError::PaginationGap));

    // 5. Path-segment validation rejects traversal, query, fragment, encoding, and whitespace
    //    characters without issuing any HTTP request.
    let requests_before = fake.requests().len();
    for unsafe_id in [
        "",
        ".",
        "..",
        "../users",
        "foo/bar",
        "foo\\bar",
        "foo?bar",
        "foo#baz",
        "foo%2fbar",
        "foo bar",
        "foo\nbar",
    ] {
        let listing = client
            .incident_log_entries(&auth, unsafe_id, deadline_in(5))
            .await;
        assert_eq!(
            listing.error,
            Some(SourceError::InvalidResponse),
            "unsafe incident id {unsafe_id:?} must be refused"
        );
    }
    assert_eq!(fake.requests().len(), requests_before);
}

#[test]
fn rule1_exact_oncall_boundaries_multilevel_v3_failure_whitespace_and_direct_user() {
    let now = sample_time();

    // Exact boundary: `start == observed_at` is ACTIVE; `end == observed_at` is NOT active.
    let mut boundary_inputs = Inputs::empty(now);
    boundary_inputs.services = vec![
        Service {
            id: "SVC-START-EQ".to_owned(),
            name: Some("Start Inclusive Service".to_owned()),
            summary: None,
            status: "maintenance".to_owned(),
            escalation_policy_id: Some("EP-START".to_owned()),
            escalation_policy_summary: None,
        },
        Service {
            id: "SVC-END-EQ".to_owned(),
            name: Some("End Exclusive Service".to_owned()),
            summary: None,
            status: "critical".to_owned(),
            escalation_policy_id: Some("EP-END".to_owned()),
            escalation_policy_summary: None,
        },
        Service {
            id: "SVC-MULTILEVEL".to_owned(),
            name: Some("Multi-Level Policy Service".to_owned()),
            summary: None,
            status: "active".to_owned(),
            escalation_policy_id: Some("EP-MULTI".to_owned()),
            escalation_policy_summary: None,
        },
        Service {
            id: "SVC-V3-EMPTY".to_owned(),
            name: Some("Unstaffed V3 Shift Service".to_owned()),
            summary: None,
            status: "active".to_owned(),
            escalation_policy_id: Some("EP-V3-EMPTY".to_owned()),
            escalation_policy_summary: None,
        },
        Service {
            id: "SVC-DIRECT-ONLY-ONCALL".to_owned(),
            name: Some("Direct User Oncall Only Service".to_owned()),
            summary: None,
            status: "active".to_owned(),
            escalation_policy_id: Some("EP-DIRECT-AND-EMPTY-SCHED".to_owned()),
            escalation_policy_summary: None,
        },
        Service {
            id: "SVC-BLANK-EP".to_owned(),
            name: Some("Blank Policy Ref Service".to_owned()),
            summary: None,
            status: "active".to_owned(),
            escalation_policy_id: Some("   ".to_owned()),
            escalation_policy_summary: None,
        },
        Service {
            id: "SVC-DISABLED-CASE".to_owned(),
            name: Some("Disabled Mixed Case".to_owned()),
            summary: None,
            status: " Disabled ".to_owned(),
            escalation_policy_id: None,
            escalation_policy_summary: None,
        },
    ];
    boundary_inputs.escalation_policies = vec![
        EscalationPolicy {
            id: "EP-START".to_owned(),
            name: Some("Start Policy".to_owned()),
            summary: None,
            escalation_rules: vec![EscalationRule {
                targets: vec![EscalationTarget {
                    id: "SCH-START".to_owned(),
                    kind: "schedule_reference".to_owned(),
                    summary: None,
                }],
            }],
        },
        EscalationPolicy {
            id: "EP-END".to_owned(),
            name: Some("End Policy".to_owned()),
            summary: None,
            escalation_rules: vec![EscalationRule {
                targets: vec![EscalationTarget {
                    id: "SCH-END".to_owned(),
                    kind: "schedule_reference".to_owned(),
                    summary: None,
                }],
            }],
        },
        // Level 1 pages direct user only; Level 2 targets a valid schedule with active on-call.
        EscalationPolicy {
            id: "EP-MULTI".to_owned(),
            name: Some("Multi-Level Policy".to_owned()),
            summary: None,
            escalation_rules: vec![
                EscalationRule {
                    targets: vec![EscalationTarget {
                        id: "U1".to_owned(),
                        kind: "user_reference".to_owned(),
                        summary: Some("Direct User".to_owned()),
                    }],
                },
                EscalationRule {
                    targets: vec![EscalationTarget {
                        id: "SCH-MULTI".to_owned(),
                        kind: "schedule_reference".to_owned(),
                        summary: Some("Level 2 Schedule".to_owned()),
                    }],
                },
            ],
        },
        // V3 shift-based schedule with NO active oncall MUST fail as NoActiveOncall.
        EscalationPolicy {
            id: "EP-V3-EMPTY".to_owned(),
            name: Some("Empty V3 Policy".to_owned()),
            summary: None,
            escalation_rules: vec![EscalationRule {
                targets: vec![EscalationTarget {
                    id: "SCH-V3-EMPTY".to_owned(),
                    kind: "schedule_v3_reference".to_owned(),
                    summary: Some("Unstaffed V3 Shifts".to_owned()),
                }],
            }],
        },
        // Policy has a valid v2 schedule (unstaffed) AND a direct user target with an active
        // direct-user oncall (`schedule: None`): MUST still fail as NoActiveOncall.
        EscalationPolicy {
            id: "EP-DIRECT-AND-EMPTY-SCHED".to_owned(),
            name: Some("Mixed Policy".to_owned()),
            summary: None,
            escalation_rules: vec![EscalationRule {
                targets: vec![
                    EscalationTarget {
                        id: "U1".to_owned(),
                        kind: "user_reference".to_owned(),
                        summary: None,
                    },
                    EscalationTarget {
                        id: "SCH-UNSTAFFED".to_owned(),
                        kind: "schedule_reference".to_owned(),
                        summary: None,
                    },
                ],
            }],
        },
    ];
    boundary_inputs.schedules = vec![
        Schedule {
            id: "SCH-START".to_owned(),
            name: Some("Start Schedule".to_owned()),
            summary: None,
        },
        Schedule {
            id: "SCH-END".to_owned(),
            name: Some("End Schedule".to_owned()),
            summary: None,
        },
        Schedule {
            id: "SCH-MULTI".to_owned(),
            name: Some("Level 2 Schedule".to_owned()),
            summary: None,
        },
        Schedule {
            id: "SCH-UNSTAFFED".to_owned(),
            name: Some("Unstaffed Schedule".to_owned()),
            summary: None,
        },
    ];
    boundary_inputs.oncalls = vec![
        Oncall {
            escalation_policy_id: Some("EP-START".to_owned()),
            escalation_level: Some(1),
            schedule_id: Some("SCH-START".to_owned()),
            schedule_summary: None,
            user_id: Some("U1".to_owned()),
            user_summary: Some("Priya".to_owned()),
            start: Some(now),
            end: Some(now + ChronoDuration::hours(1)),
        },
        Oncall {
            escalation_policy_id: Some("EP-END".to_owned()),
            escalation_level: Some(1),
            schedule_id: Some("SCH-END".to_owned()),
            schedule_summary: None,
            user_id: Some("U1".to_owned()),
            user_summary: Some("Priya".to_owned()),
            start: Some(now - ChronoDuration::hours(1)),
            end: Some(now),
        },
        Oncall {
            escalation_policy_id: Some("EP-MULTI".to_owned()),
            escalation_level: Some(2),
            schedule_id: Some("SCH-MULTI".to_owned()),
            schedule_summary: None,
            user_id: Some("U2".to_owned()),
            user_summary: Some("Samira".to_owned()),
            start: Some(now - ChronoDuration::minutes(30)),
            end: Some(now + ChronoDuration::hours(2)),
        },
        // Direct user oncall (`schedule_id: None`) MUST NOT satisfy schedule coverage.
        Oncall {
            escalation_policy_id: Some("EP-DIRECT-AND-EMPTY-SCHED".to_owned()),
            escalation_level: Some(1),
            schedule_id: None,
            schedule_summary: None,
            user_id: Some("U1".to_owned()),
            user_summary: Some("Priya".to_owned()),
            start: None,
            end: None,
        },
    ];

    let (assessment, _) = evaluate_service_coverage(&boundary_inputs);
    assert_eq!(assessment.outcome, Outcome::Failed);
    assert_eq!(assessment.total_services, 7);
    assert_eq!(assessment.disabled_services, 1);
    assert_eq!(assessment.enabled_services, 6);
    assert_eq!(assessment.covered_services, 2);
    assert_eq!(assessment.missing_escalation_policy_services, 1);
    assert_eq!(assessment.no_schedule_services, 0);
    assert_eq!(assessment.no_active_oncall_services, 3);

    let status_of = |service_id: &str| {
        assessment
            .services
            .iter()
            .find(|row| row.service_id == service_id)
            .unwrap()
            .status
    };
    assert_eq!(status_of("SVC-START-EQ"), ServiceCoverageStatus::Covered);
    assert_eq!(
        status_of("SVC-END-EQ"),
        ServiceCoverageStatus::NoActiveOncall
    );
    assert_eq!(status_of("SVC-MULTILEVEL"), ServiceCoverageStatus::Covered);
    assert_eq!(
        status_of("SVC-V3-EMPTY"),
        ServiceCoverageStatus::NoActiveOncall
    );
    assert_eq!(
        status_of("SVC-DIRECT-ONLY-ONCALL"),
        ServiceCoverageStatus::NoActiveOncall
    );
    assert_eq!(
        status_of("SVC-BLANK-EP"),
        ServiceCoverageStatus::MissingEscalationPolicy
    );
}

#[test]
fn rules_2_and_3_independent_lookback_windows_custom_priority_and_action_item_edge_cases() {
    let now = sample_time();

    // 1. Different lookback windows on Rule 2 (7d) vs Rule 3 (30d): each rule filters incidents
    //    strictly to its own `[observed_at - lookback_days, observed_at]` window.
    let mut window_inputs = Inputs::empty(now);
    window_inputs.window_from = Some(now - ChronoDuration::days(30));
    let inc_2d = sample_incident(
        "INC-2D",
        "resolved",
        "high",
        now - ChronoDuration::days(2),
        Some(now - ChronoDuration::days(2) + ChronoDuration::minutes(5)),
        Some(now - ChronoDuration::days(2) + ChronoDuration::minutes(30)),
    );
    let inc_7d_exact = sample_incident(
        "INC-7D-EXACT",
        "resolved",
        "high",
        now - ChronoDuration::days(7),
        Some(now - ChronoDuration::days(7) + ChronoDuration::minutes(5)),
        Some(now - ChronoDuration::days(7) + ChronoDuration::minutes(30)),
    );
    let inc_15d = sample_incident(
        "INC-15D",
        "resolved",
        "high",
        now - ChronoDuration::days(15),
        None, // Missing ack: MUST NOT fail Rule 2 because 15d > Rule 2's 7d window!
        Some(now - ChronoDuration::days(15) + ChronoDuration::minutes(30)),
    );
    let inc_31d = sample_incident(
        "INC-31D",
        "resolved",
        "high",
        now - ChronoDuration::days(31),
        None,
        Some(now - ChronoDuration::days(31) + ChronoDuration::minutes(30)),
    );
    window_inputs.incidents = vec![inc_2d, inc_7d_exact, inc_15d, inc_31d];

    let rule2_7d = Settings::defaults(INCIDENT_TIMINGS_PARAMETERS.parameters).with_for(
        INCIDENT_TIMINGS_PARAMETERS.parameters,
        INCIDENT_LOOKBACK_DAYS.key,
        ParamValue::Days { days: 7 },
    );
    let rule3_30d = Settings::defaults(POST_INCIDENT_REVIEWS_PARAMETERS.parameters).with_for(
        POST_INCIDENT_REVIEWS_PARAMETERS.parameters,
        INCIDENT_LOOKBACK_DAYS.key,
        ParamValue::Days { days: 30 },
    );

    let (timings, _) = evaluate_incident_timings(&window_inputs, &rule2_7d);
    assert_eq!(timings.outcome, Outcome::Passed);
    assert_eq!(timings.total_incidents, 2);
    let timing_ids: Vec<&str> = timings
        .incidents
        .iter()
        .map(|row| row.incident_id.as_str())
        .collect();
    assert_eq!(timing_ids, vec!["INC-7D-EXACT", "INC-2D"]);

    let (reviews, _) = evaluate_post_incident_reviews(&window_inputs, &rule3_30d);
    assert_eq!(reviews.outcome, Outcome::Failed);
    assert_eq!(reviews.major_incidents, 3);
    assert_eq!(reviews.missing_reviews, 3);
    let review_ids: Vec<&str> = reviews
        .incidents
        .iter()
        .map(|row| row.incident_id.as_str())
        .collect();
    assert_eq!(review_ids, vec!["INC-15D", "INC-7D-EXACT", "INC-2D"]);

    // 2. Custom `major_incident_priorities`: an incident with `priority: None` and
    //    `urgency: "high"` is NOT a major incident, whereas blank `priority.name` falls back to
    //    trimmed `priority.summary`.
    let t0 = now - ChronoDuration::hours(4);
    let mut prio_inputs = Inputs::empty(now);
    prio_inputs.window_from = Some(now - ChronoDuration::days(30));
    let high_no_prio = sample_incident(
        "INC-HIGH-NOPRIO",
        "resolved",
        "high",
        t0,
        Some(t0 + ChronoDuration::minutes(2)),
        Some(t0 + ChronoDuration::minutes(20)),
    );
    let mut blank_name_sev1 = sample_incident(
        "INC-BLANK-NAME",
        "resolved",
        "low",
        t0 + ChronoDuration::minutes(1),
        Some(t0 + ChronoDuration::minutes(3)),
        Some(t0 + ChronoDuration::minutes(25)),
    );
    blank_name_sev1.priority_name = Some("   ".to_owned());
    blank_name_sev1.priority_summary = Some(" sev1 ".to_owned());
    prio_inputs.incidents = vec![high_no_prio, blank_name_sev1];

    let custom_prios = Settings::defaults(POST_INCIDENT_REVIEWS_PARAMETERS.parameters).with_for(
        POST_INCIDENT_REVIEWS_PARAMETERS.parameters,
        MAJOR_INCIDENT_PRIORITIES.key,
        ParamValue::Names {
            names: vec![" P1 ".to_owned(), "SEV1".to_owned(), "p1".to_owned()],
        },
    );
    let (prio_eval, _) = evaluate_post_incident_reviews(&prio_inputs, &custom_prios);
    assert_eq!(prio_eval.outcome, Outcome::Failed);
    assert_eq!(prio_eval.major_incidents, 1);
    assert_eq!(prio_eval.incidents[0].incident_id, "INC-BLANK-NAME");

    // 3. Action items follow-up traps:
    //    - `action_item_count: 1, completed_action_item_count: 1` with listed item having
    //      `completed_at: None` MUST fail as `FollowUpsIncomplete`.
    //    - `action_item_count: 2, completed_action_item_count: 1` with 0 listed items MUST fail
    //      as `FollowUpsIncomplete`.
    let mut followup_inputs = Inputs::empty(now);
    followup_inputs.window_from = Some(now - ChronoDuration::days(30));
    followup_inputs.incidents = vec![
        sample_incident(
            "INC-NULL-COMPLETED-AT",
            "resolved",
            "high",
            t0,
            Some(t0 + ChronoDuration::minutes(2)),
            Some(t0 + ChronoDuration::minutes(20)),
        ),
        sample_incident(
            "INC-COUNT-GAP-ZERO-LISTED",
            "resolved",
            "high",
            t0 + ChronoDuration::minutes(5),
            Some(t0 + ChronoDuration::minutes(7)),
            Some(t0 + ChronoDuration::minutes(25)),
        ),
    ];
    followup_inputs.incident_reviews = vec![
        IncidentReview {
            id: "REV-A".to_owned(),
            incident_id: "INC-NULL-COMPLETED-AT".to_owned(),
            status: "completed".to_owned(),
            completed_at: Some(t0 + ChronoDuration::hours(2)),
            action_item_count: 1,
            completed_action_item_count: 1,
        },
        IncidentReview {
            id: "REV-B".to_owned(),
            incident_id: "INC-COUNT-GAP-ZERO-LISTED".to_owned(),
            status: "completed".to_owned(),
            completed_at: Some(t0 + ChronoDuration::hours(2)),
            action_item_count: 2,
            completed_action_item_count: 1,
        },
    ];
    followup_inputs.action_items = vec![ActionItem {
        id: "AI-NULL-TS".to_owned(),
        incident_id: "INC-NULL-COMPLETED-AT".to_owned(),
        status: "completed".to_owned(),
        completed_at: None,
    }];
    let (followup_eval, _) = evaluate_post_incident_reviews(&followup_inputs, &rule3_30d);
    assert_eq!(followup_eval.outcome, Outcome::Failed);
    assert_eq!(followup_eval.incomplete_follow_ups, 2);
    assert!(
        followup_eval
            .incidents
            .iter()
            .all(|row| row.status == ReviewCheckStatus::FollowUpsIncomplete)
    );
}

#[test]
fn portable_replay_judges_reject_readdressed_tampering_across_all_four_rules() {
    let now = sample_time();
    let t0 = now - ChronoDuration::hours(3);
    let settings = RuleSettings::defaults();

    // Build checks for all 4 rules (Rules 1-3 Failing, Rule 4 Passing).
    let mut inputs = Inputs::empty(now);
    inputs.window_from = Some(now - ChronoDuration::days(30));
    inputs.services = vec![Service {
        id: "SVC-1".to_owned(),
        name: Some("Orphan Service".to_owned()),
        summary: None,
        status: "active".to_owned(),
        escalation_policy_id: None,
        escalation_policy_summary: None,
    }];
    inputs.incidents = vec![sample_incident(
        "INC-1",
        "resolved",
        "high",
        t0,
        None,
        Some(t0 + ChronoDuration::minutes(20)),
    )];
    inputs.audit_records = vec![AuditRecord {
        id: "AUD-1".to_owned(),
        execution_time: now - ChronoDuration::minutes(10),
    }];

    let (svc_eval, _) = evaluate_service_coverage(&inputs);
    let svc_check = service_coverage_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &inputs,
        &svc_eval,
        now,
    );
    let (timings_eval, _) = evaluate_incident_timings(&inputs, &settings.incident_timings);
    let timings_check = incident_timings_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &inputs,
        &timings_eval,
        &settings.incident_timings,
        now,
    );
    let (reviews_eval, _) =
        evaluate_post_incident_reviews(&inputs, &settings.post_incident_reviews);
    let reviews_check = post_incident_reviews_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &inputs,
        &reviews_eval,
        &settings.post_incident_reviews,
        now,
    );
    let (audit_eval, _) = evaluate_audit_trail(&inputs);
    let audit_check = audit_trail_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &inputs,
        &audit_eval,
        now,
    );

    // Sanity check: unmodified readdressed bundles verify through both replay_judged and
    // verify_judged; a mismatched digest is rejected.
    for (check, expected) in [
        (&svc_check, ContractOutcome::Failed),
        (&timings_check, ContractOutcome::Failed),
        (&reviews_check, ContractOutcome::Failed),
        (&audit_check, ContractOutcome::Passed),
    ] {
        let bundle = readdressed_bundle(check, |_| {});
        let bytes = serde_json::to_vec(&bundle).unwrap();
        let digest = open_compliance_google_workspace::portable::digest(&bytes);
        assert_eq!(
            portable::verify_judged(bytes.as_slice(), &digest, RULES, &JUDGES)
                .unwrap()
                .outcome,
            expected
        );
        assert!(portable::verify_judged(bytes.as_slice(), "sha256:0000", RULES, &JUDGES).is_err());
    }

    // Rule 1 judge tampering (even after readdressing check_id):
    assert!(
        readdressed_bundle(&svc_check, |doc| {
            doc["outcome"] = json!("passed");
        })
        .replay_judged(RULES, &JUDGES)
        .is_err()
    );
    assert!(
        readdressed_bundle(&svc_check, |doc| {
            doc["judged"]["coveredServices"] = json!(1);
        })
        .replay_judged(RULES, &JUDGES)
        .is_err()
    );
    assert!(
        readdressed_bundle(&svc_check, |doc| {
            doc["judged"]["extraField"] = json!(true);
        })
        .replay_judged(RULES, &JUDGES)
        .is_err()
    );
    assert!(
        readdressed_bundle(&svc_check, |doc| {
            doc["coverage"] = json!({"state": "partial", "reasons": ["rate_limit"]});
            doc["outcome"] = json!("passed");
        })
        .replay_judged(RULES, &JUDGES)
        .is_err()
    );

    // Rule 2 judge tampering (even after readdressing check_id):
    assert!(
        readdressed_bundle(&timings_check, |doc| {
            doc["outcome"] = json!("passed");
        })
        .replay_judged(RULES, &JUDGES)
        .is_err()
    );
    assert!(
        readdressed_bundle(&timings_check, |doc| {
            doc["judged"]["totalIncidents"] = json!(99);
        })
        .replay_judged(RULES, &JUDGES)
        .is_err()
    );
    assert!(
        readdressed_bundle(&timings_check, |doc| {
            doc["settings"][0] = json!({
                "key": INCIDENT_LOOKBACK_DAYS.key,
                "label": INCIDENT_LOOKBACK_DAYS.label,
                "state": "operator",
                "value": {"kind": "days", "days": 181},
            });
        })
        .replay_judged(RULES, &JUDGES)
        .is_err()
    );

    // Rule 3 judge tampering (even after readdressing check_id):
    assert!(
        readdressed_bundle(&reviews_check, |doc| {
            doc["outcome"] = json!("passed");
        })
        .replay_judged(RULES, &JUDGES)
        .is_err()
    );
    assert!(
        readdressed_bundle(&reviews_check, |doc| {
            doc["judged"]["majorIncidents"] = json!(5);
        })
        .replay_judged(RULES, &JUDGES)
        .is_err()
    );
    assert!(
        readdressed_bundle(&reviews_check, |doc| {
            doc["settings"][1] = json!({
                "key": MAJOR_INCIDENT_PRIORITIES.key,
                "label": MAJOR_INCIDENT_PRIORITIES.label,
                "state": "operator",
                "value": {"kind": "names", "names": ["SEV1"]},
            });
        })
        .replay_judged(RULES, &JUDGES)
        .is_err()
    );

    // Rule 4 judge tampering (even after readdressing check_id):
    assert!(
        readdressed_bundle(&audit_check, |doc| {
            doc["outcome"] = json!("failed");
        })
        .replay_judged(RULES, &JUDGES)
        .is_err()
    );
    assert!(
        readdressed_bundle(&audit_check, |doc| {
            doc["judged"] = json!({"complete": false, "recordCount": 1});
            doc["outcome"] = json!("insufficient_evidence");
        })
        .replay_judged(RULES, &JUDGES)
        .is_err()
    );
    assert!(
        readdressed_bundle(&audit_check, |doc| {
            doc["settings"] = json!([{
                "key": "unexpected",
                "label": "Unexpected",
                "state": "unset",
            }]);
        })
        .replay_judged(RULES, &JUDGES)
        .is_err()
    );
}

#[test]
fn incident_overview_rows_unions_review_only_incidents_with_null_timing_status() {
    let now = sample_time();

    // (a) review_lookback_days (30d) > incident_lookback_days (7d) with a failing older major
    //     incident outside Rule 2's window: Rule 3's incident must still appear in the overview
    //     table, sorted failing-first, with timing_status = None and metadata hydrated from inputs.
    let mut wider_review_inputs = Inputs::empty(now);
    wider_review_inputs.window_from = Some(now - ChronoDuration::days(30));
    wider_review_inputs.services = vec![Service {
        id: "PSVC1".to_owned(),
        name: Some("Checkout API Service".to_owned()),
        summary: None,
        status: "active".to_owned(),
        escalation_policy_id: Some("PEPOL1".to_owned()),
        escalation_policy_summary: None,
    }];
    let recent_created = now - ChronoDuration::days(1);
    let recent_ack = recent_created + ChronoDuration::minutes(2);
    let recent_res = recent_created + ChronoDuration::minutes(15);
    let mut recent = sample_incident(
        "PINC-RECENT",
        "resolved",
        "low",
        recent_created,
        Some(recent_ack),
        Some(recent_res),
    );
    recent.incident_number = Some(101);

    let older_created = now - ChronoDuration::days(15);
    let older_ack = older_created + ChronoDuration::minutes(5);
    let older_res = older_created + ChronoDuration::minutes(40);
    let mut older_major = sample_incident(
        "PINC-OLDER-MAJOR",
        "resolved",
        "high",
        older_created,
        Some(older_ack),
        Some(older_res),
    );
    older_major.incident_number = Some(99);
    older_major.priority_name = Some("P1".to_owned());
    wider_review_inputs.incidents = vec![recent, older_major];

    let split_window_settings = RuleSettings {
        incident_timings: Settings::defaults(INCIDENT_TIMINGS_PARAMETERS.parameters).with_for(
            INCIDENT_TIMINGS_PARAMETERS.parameters,
            INCIDENT_LOOKBACK_DAYS.key,
            ParamValue::Days { days: 7 },
        ),
        post_incident_reviews: Settings::defaults(POST_INCIDENT_REVIEWS_PARAMETERS.parameters)
            .with_for(
                POST_INCIDENT_REVIEWS_PARAMETERS.parameters,
                INCIDENT_LOOKBACK_DAYS.key,
                ParamValue::Days { days: 30 },
            ),
    };
    let (timings, _) = evaluate_incident_timings(
        &wider_review_inputs,
        &split_window_settings.incident_timings,
    );
    let (reviews, _) = evaluate_post_incident_reviews(
        &wider_review_inputs,
        &split_window_settings.post_incident_reviews,
    );
    assert_eq!(timings.incidents.len(), 1);
    assert_eq!(reviews.incidents.len(), 1);

    let rows = incident_overview_rows(
        &timings,
        &reviews,
        &split_window_settings.parameters(),
        &wider_review_inputs,
    );
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].incident_id, "PINC-OLDER-MAJOR");
    assert_eq!(rows[0].incident_number, Some(99));
    assert_eq!(rows[0].title, "Incident PINC-OLDER-MAJOR");
    assert_eq!(rows[0].status, "resolved");
    assert_eq!(rows[0].urgency, "high");
    assert_eq!(rows[0].priority_name.as_deref(), Some("P1"));
    assert_eq!(
        rows[0].service_name.as_deref(),
        Some("Checkout API Service")
    );
    assert!(rows[0].major_incident);
    assert_eq!(rows[0].created_at, older_created);
    assert_eq!(rows[0].acknowledged_at, Some(older_ack));
    assert_eq!(rows[0].resolved_at, Some(older_res));
    assert_eq!(rows[0].time_to_acknowledge_seconds, Some(300));
    assert_eq!(rows[0].time_to_resolve_seconds, Some(2400));
    assert_eq!(rows[0].timing_status, None);
    assert_eq!(
        rows[0].review_status,
        Some(ReviewCheckStatus::MissingReview)
    );
    assert_eq!(
        serde_json::to_value(&rows[0]).unwrap()["timingStatus"],
        Value::Null
    );

    assert_eq!(rows[1].incident_id, "PINC-RECENT");
    assert_eq!(rows[1].timing_status, Some(IncidentTimingStatus::Recorded));
    assert_eq!(rows[1].review_status, None);

    // (b) incident_logs_error fails Rule 2 (InsufficientEvidence, 0 timing rows) while Rule 3
    //     completes: Rule 3's major incident must appear in incident_overview_rows with
    //     timing_status = None and hydrated metadata from receipt inputs.
    let mut logs_failed_inputs = Inputs::empty(now);
    logs_failed_inputs.window_from = Some(now - ChronoDuration::days(30));
    logs_failed_inputs.incident_logs_error = Some(SourceError::Unavailable);
    let inc_created = now - ChronoDuration::hours(5);
    let inc_res = inc_created + ChronoDuration::minutes(30);
    let mut inc = sample_incident(
        "PINC-LOGS-UNAVAIL",
        "resolved",
        "high",
        inc_created,
        None,
        Some(inc_res),
    );
    inc.incident_number = Some(205);
    inc.priority_name = Some("SEV1".to_owned());
    logs_failed_inputs.incidents = vec![inc];
    logs_failed_inputs.incident_reviews = vec![IncidentReview {
        id: "PRVW-205".to_owned(),
        incident_id: "PINC-LOGS-UNAVAIL".to_owned(),
        status: "completed".to_owned(),
        completed_at: Some(inc_res + ChronoDuration::hours(1)),
        action_item_count: 2,
        completed_action_item_count: 1,
    }];
    logs_failed_inputs.action_items = vec![
        ActionItem {
            id: "PAI-1".to_owned(),
            incident_id: "PINC-LOGS-UNAVAIL".to_owned(),
            status: "completed".to_owned(),
            completed_at: Some(inc_res + ChronoDuration::minutes(45)),
        },
        ActionItem {
            id: "PAI-2".to_owned(),
            incident_id: "PINC-LOGS-UNAVAIL".to_owned(),
            status: "incomplete".to_owned(),
            completed_at: None,
        },
    ];

    let default_settings = RuleSettings::defaults();
    let (failed_timings, _) =
        evaluate_incident_timings(&logs_failed_inputs, &default_settings.incident_timings);
    let (completed_reviews, _) = evaluate_post_incident_reviews(
        &logs_failed_inputs,
        &default_settings.post_incident_reviews,
    );
    assert_eq!(failed_timings.outcome, Outcome::InsufficientEvidence);
    assert!(failed_timings.incidents.is_empty());
    assert_eq!(completed_reviews.outcome, Outcome::Failed);
    assert_eq!(completed_reviews.incidents.len(), 1);

    let rows = incident_overview_rows(
        &failed_timings,
        &completed_reviews,
        &default_settings.parameters(),
        &logs_failed_inputs,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].incident_id, "PINC-LOGS-UNAVAIL");
    assert_eq!(rows[0].incident_number, Some(205));
    assert_eq!(rows[0].status, "resolved");
    assert_eq!(rows[0].urgency, "high");
    assert_eq!(rows[0].priority_name.as_deref(), Some("SEV1"));
    assert_eq!(rows[0].service_name.as_deref(), Some("Checkout API"));
    assert!(rows[0].major_incident);
    assert_eq!(rows[0].acknowledged_at, None);
    assert_eq!(rows[0].resolved_at, Some(inc_res));
    assert_eq!(rows[0].time_to_acknowledge_seconds, None);
    assert_eq!(rows[0].time_to_resolve_seconds, Some(1800));
    assert_eq!(rows[0].timing_status, None);
    assert_eq!(
        rows[0].review_status,
        Some(ReviewCheckStatus::FollowUpsIncomplete)
    );
    assert_eq!(rows[0].action_items_completed, 1);
    assert_eq!(rows[0].action_items_total, 2);
    assert!(rows[0].reason.contains("follow-up action items"));
}

#[test]
fn services_scope_denied_does_not_attach_scope_not_granted_to_complete_rule_2_check() {
    assert_eq!(INCIDENT_TIMINGS.permissions, &[SCOPE_INCIDENTS]);
    let now = sample_time();
    let settings = RuleSettings::defaults();
    let created = now - ChronoDuration::hours(4);
    let ack = created + ChronoDuration::minutes(3);
    let resolved = created + ChronoDuration::minutes(25);

    let mut inputs = Inputs::empty(now);
    inputs.window_from = Some(now - ChronoDuration::days(30));
    inputs.services_error = Some(SourceError::ScopeDenied);
    inputs.missing_scopes.push(SCOPE_SERVICES.to_owned());
    inputs.incidents = vec![sample_incident(
        "PINC-SVC-DENIED",
        "resolved",
        "low",
        created,
        Some(ack),
        Some(resolved),
    )];

    let (assessment, judged) = evaluate_incident_timings(&inputs, &settings.incident_timings);
    assert_eq!(assessment.outcome, Outcome::Passed);
    assert_eq!(assessment.coverage, CoverageState::Complete);
    assert!(judged.complete);
    assert_eq!(
        assessment.incidents[0].service_name.as_deref(),
        Some("Checkout API")
    );

    let check = incident_timings_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &inputs,
        &assessment,
        &settings.incident_timings,
        now,
    );
    assert_eq!(check.outcome(), ContractOutcome::Passed);
    assert_eq!(check.collection().coverage.state(), CoverageState::Complete);
    assert!(
        !check
            .observations()
            .iter()
            .any(|obs| obs.label == "Scope not granted" || obs.key.starts_with("scope-")),
        "complete Rule 2 check must not carry a contradictory Scope not granted observation"
    );
    assert_eq!(
        portable::export("northwind", &check)
            .unwrap()
            .replay_judged(RULES, &JUDGES)
            .unwrap()
            .outcome,
        ContractOutcome::Passed
    );

    // When incidents.read itself is denied alongside services.read, Rule 2 is incomplete and
    // reports only incidents.read (not services.read).
    let mut incidents_denied = inputs.clone();
    incidents_denied.incidents_error = Some(SourceError::ScopeDenied);
    incidents_denied
        .missing_scopes
        .push(SCOPE_INCIDENTS.to_owned());
    let (denied_eval, _) = evaluate_incident_timings(&incidents_denied, &settings.incident_timings);
    let denied_check = incident_timings_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &incidents_denied,
        &denied_eval,
        &settings.incident_timings,
        now,
    );
    assert_eq!(
        denied_check.outcome(),
        ContractOutcome::InsufficientEvidence
    );
    let scope_keys: Vec<&str> = denied_check
        .observations()
        .iter()
        .filter(|obs| obs.label == "Scope not granted")
        .map(|obs| obs.key.as_str())
        .collect();
    assert_eq!(scope_keys, vec!["scope-incidents.read"]);

    // Sibling guard on Rule 3: if log_entries returned 403 (adding incidents.read to
    // missing_scopes) while /incidents, /incidents/reviews, and /action_items all succeeded, a
    // complete Rule 3 check must not attach a contradictory Scope not granted observation.
    let mut logs_denied = Inputs::empty(now);
    logs_denied.window_from = Some(now - ChronoDuration::days(30));
    logs_denied.incident_logs_error = Some(SourceError::ScopeDenied);
    logs_denied.missing_scopes.push(SCOPE_INCIDENTS.to_owned());
    let (pir_eval, _) =
        evaluate_post_incident_reviews(&logs_denied, &settings.post_incident_reviews);
    assert_eq!(pir_eval.outcome, Outcome::Passed);
    assert_eq!(pir_eval.coverage, CoverageState::Complete);
    let pir_check = post_incident_reviews_result(
        "northwind",
        "https://northwind.pagerduty.com",
        "PagerDuty (northwind, US)",
        &logs_denied,
        &pir_eval,
        &settings.post_incident_reviews,
        now,
    );
    assert!(
        !pir_check
            .observations()
            .iter()
            .any(|obs| obs.label == "Scope not granted" || obs.key.starts_with("scope-"))
    );
}

#[tokio::test]
async fn classic_pagination_clamps_limit_to_remaining_ceiling() {
    let fake = FakePagerduty::start().await;
    let client = PagerdutyClient::new(fake.origin.clone(), fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(5));
    let auth = AuthHeader::from_api_key(&SecretValue::new(API_KEY).unwrap()).unwrap();

    #[derive(serde::Deserialize)]
    struct SyntheticClassicPage {
        start: usize,
        count: usize,
        more: bool,
        #[serde(default)]
        total: Option<u64>,
    }

    let parse_classic = |bytes: &[u8]| -> Option<ClassicPage<usize>> {
        let page: SyntheticClassicPage = serde_json::from_slice(bytes).ok()?;
        let items = (page.start..page.start + page.count).collect();
        Some(ClassicPage {
            items,
            more: page.more,
            total: page.total,
        })
    };

    // Intermediate short page ends at offset 9950 (50 records remaining below the 10,000 classic
    // ceiling): the next request MUST clamp limit to 50 rather than sending offset=9950&limit=100.
    fake.set(
        "/services?limit=100&offset=0&total=true",
        vec![Page::ok(json!({
            "start": 0,
            "count": 9950,
            "more": true,
            "total": CLASSIC_PAGINATION_MAX_RECORDS,
        }))],
    );
    fake.set(
        "/services?limit=50&offset=9950&total=true",
        vec![Page::ok(json!({
            "start": 9950,
            "count": 50,
            "more": false,
            "total": CLASSIC_PAGINATION_MAX_RECORDS,
        }))],
    );

    let listing = client
        .paginate_classic(
            "/services",
            &[],
            &auth,
            deadline_in(10),
            parse_classic,
            |item| Some(item.to_string()),
        )
        .await;
    assert_eq!(listing.error, None);
    assert_eq!(listing.items.len(), CLASSIC_PAGINATION_MAX_RECORDS as usize);
    assert_eq!(fake.hits("/services?limit=50&offset=9950&total=true"), 1);
    assert_eq!(fake.hits("/services?limit=100&offset=9950&total=true"), 0);
}

#[tokio::test]
async fn observe_anchors_observed_at_to_started_at_across_delayed_log_fanout() {
    let now = Utc::now();
    let fake = FakePagerduty::start().await;
    fake.serve_all_covered(now);

    // Delay /incidents/PINC1/log_entries so wall-clock time visibly advances during the fan-out.
    let inc1_created = now - ChronoDuration::hours(6);
    let inc1_ack = inc1_created + ChronoDuration::minutes(4);
    let inc1_resolved = now - ChronoDuration::hours(5);
    fake.set(
        &log_entries_first_page("PINC1"),
        vec![
            Page::ok(classic_page(
                "log_entries",
                vec![
                    log_entry_json("PLOG1", "trigger_log_entry", inc1_created),
                    log_entry_json("PLOG2", "acknowledge_log_entry", inc1_ack),
                    log_entry_json("PLOG3", "resolve_log_entry", inc1_resolved),
                ],
                false,
                Some(3),
            ))
            .with_delay(Duration::from_millis(200)),
        ],
    );

    let (_key_dir, key_path) = api_key_file();
    let config = Config::fixture_api_key(
        "northwind",
        Region::Us,
        Some("northwind"),
        fake.origin.clone(),
        key_path,
    );
    let settings = RuleSettings::defaults();
    let collected = observe(&config, &settings, deadline_in(10)).await;

    // inputs.observed_at must remain anchored to started_at (matching GET /incidents `until` and
    // the GET /oncalls observation instant), while collected.finished_at tracks wall completion.
    assert_eq!(collected.receipt.inputs.observed_at, collected.started_at);
    assert!(
        collected.finished_at >= collected.started_at + ChronoDuration::milliseconds(150),
        "expected delayed log_entries fan-out to advance finished_at past started_at"
    );
    let expected_window_from = collected.started_at - ChronoDuration::days(30);
    assert_eq!(
        collected.receipt.inputs.window_from,
        Some(expected_window_from)
    );
    assert_eq!(
        collected.receipt.assessments.incident_timings.window_from,
        Some(expected_window_from)
    );
    assert_eq!(
        collected
            .receipt
            .assessments
            .post_incident_reviews
            .window_from,
        Some(expected_window_from)
    );

    let incidents_path = fake
        .requests()
        .into_iter()
        .find_map(|(path, _)| path.starts_with("/incidents?").then_some(path))
        .expect("GET /incidents request recorded");
    let query = incidents_path.split_once('?').unwrap().1;
    let until_param = url::form_urlencoded::parse(query.as_bytes())
        .find_map(|(k, v)| (k == "until").then(|| v.into_owned()))
        .expect("until query param present");
    assert_eq!(
        until_param,
        collected
            .started_at
            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
    );

    // An on-call shift ending between started_at and finished_at was active at observed_at
    // (started_at) and must evaluate Covered rather than racing with the delayed log fan-out.
    let mut boundary_inputs = collected.receipt.inputs.clone();
    for oncall in &mut boundary_inputs.oncalls {
        oncall.end = Some(collected.started_at + ChronoDuration::milliseconds(100));
    }
    let (at_started, _) = evaluate_service_coverage(&boundary_inputs);
    assert_eq!(at_started.outcome, Outcome::Passed);
    assert!(
        at_started
            .services
            .iter()
            .all(|row| row.status == ServiceCoverageStatus::Covered)
    );
    boundary_inputs.observed_at = collected.finished_at;
    let (at_finished, _) = evaluate_service_coverage(&boundary_inputs);
    assert_eq!(at_finished.outcome, Outcome::Failed);
}

#[tokio::test]
async fn oncalls_sends_observed_at_since_until_utc_and_passes_across_shift_handoff() {
    let handoff = Utc::now().trunc_subsecs(0) + ChronoDuration::seconds(60);
    let fake = FakePagerduty::start().await;
    fake.serve_all_covered(handoff - ChronoDuration::hours(2));

    let before_shift = classic_page(
        "oncalls",
        vec![
            oncall_json(
                "PEPOL1",
                1,
                Some(("PSCHED1", "schedule_reference", "Checkout Primary")),
                ("PUSER1", "Priya Nair"),
                Some(handoff - ChronoDuration::hours(8)),
                Some(handoff),
            ),
            oncall_json(
                "PEPOL2",
                1,
                Some(("PV3SCHED2", "schedule_v3_reference", "Payments Shifts v3")),
                ("PUSER1", "Priya Nair"),
                Some(handoff - ChronoDuration::hours(8)),
                Some(handoff),
            ),
        ],
        false,
        Some(2),
    );
    let after_shift = classic_page(
        "oncalls",
        vec![
            oncall_json(
                "PEPOL1",
                1,
                Some(("PSCHED1", "schedule_reference", "Checkout Primary")),
                ("PUSER2", "Samira Okafor"),
                Some(handoff),
                Some(handoff + ChronoDuration::hours(8)),
            ),
            oncall_json(
                "PEPOL2",
                1,
                Some(("PV3SCHED2", "schedule_v3_reference", "Payments Shifts v3")),
                ("PUSER2", "Samira Okafor"),
                Some(handoff),
                Some(handoff + ChronoDuration::hours(8)),
            ),
        ],
        false,
        Some(2),
    );
    fake.set_oncall_handoff(handoff, before_shift, after_shift);

    let (_key_dir, key_path) = api_key_file();
    let config = Config::fixture_api_key(
        "northwind",
        Region::Us,
        Some("northwind"),
        fake.origin.clone(),
        key_path,
    );
    let collected = observe(&config, &RuleSettings::defaults(), deadline_in(10)).await;

    assert_eq!(collected.started_at, collected.receipt.inputs.observed_at);
    assert_eq!(collected.started_at.timestamp_subsec_nanos(), 0);
    assert_eq!(
        collected.receipt.assessments.service_coverage.outcome,
        Outcome::Passed
    );
    assert_eq!(
        collected
            .receipt
            .assessments
            .service_coverage
            .covered_services,
        2
    );
    assert_eq!(
        collected
            .receipt
            .assessments
            .service_coverage
            .no_active_oncall_services,
        0
    );
    for row in &collected.receipt.assessments.service_coverage.services {
        assert_eq!(row.status, ServiceCoverageStatus::Covered);
        assert_eq!(row.current_responder_name.as_deref(), Some("Priya Nair"));
    }

    let oncalls_path = fake
        .requests()
        .into_iter()
        .find_map(|(path, _)| path.starts_with("/oncalls?").then_some(path))
        .expect("GET /oncalls request recorded");
    let query = oncalls_path.split_once('?').unwrap().1;
    let params: std::collections::HashMap<String, String> =
        url::form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
    let expected_at = collected
        .started_at
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    assert_eq!(
        params.get("since").map(String::as_str),
        Some(expected_at.as_str())
    );
    assert_eq!(
        params.get("until").map(String::as_str),
        Some(expected_at.as_str())
    );
    assert_eq!(params.get("time_zone").map(String::as_str), Some("UTC"));
}

#[tokio::test]
async fn oauth_isolates_incident_reviews_and_rejects_stripped_token_scopes() {
    let now = Utc::now();
    let settings = RuleSettings::defaults();
    let (_sec_dir, sec_path) = client_secret_file();

    // 1. OAuth 400 invalid_scope on incident_reviews.read isolates only Rule 3 while Rules 1, 2,
    //    and 4 pass cleanly.
    let fake_denied_reviews = FakePagerduty::start().await;
    fake_denied_reviews.serve_all_covered(now);
    fake_denied_reviews.deny_reviews_scope();
    let config_denied_reviews = Config::fixture_oauth(
        "northwind",
        Region::Us,
        "northwind",
        fake_denied_reviews.origin.clone(),
        fake_denied_reviews.origin.clone(),
        CLIENT_ID,
        sec_path.clone(),
    );
    let run_denied = observe(&config_denied_reviews, &settings, deadline_in(10)).await;
    assert_eq!(run_denied.failure, None);
    assert_eq!(run_denied.health.state, HealthState::Degraded);
    assert_eq!(
        run_denied.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    assert_eq!(
        run_denied.receipt.inputs.missing_scopes,
        vec![SCOPE_INCIDENT_REVIEWS.to_owned()]
    );
    assert_eq!(
        run_denied.receipt.assessments.service_coverage.outcome,
        Outcome::Passed
    );
    assert_eq!(
        run_denied.receipt.assessments.incident_timings.outcome,
        Outcome::Passed
    );
    assert_eq!(
        run_denied.receipt.assessments.post_incident_reviews.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        run_denied
            .receipt
            .assessments
            .post_incident_reviews
            .coverage_reasons,
        vec![CoverageReason::MissingPermission]
    );
    assert_eq!(
        run_denied.receipt.assessments.audit_trail.outcome,
        Outcome::Passed
    );
    assert_eq!(fake_denied_reviews.hits(REVIEWS_FIRST_PAGE), 0);
    assert_eq!(fake_denied_reviews.hits(ACTION_ITEMS_FIRST_PAGE), 0);

    // 2a. OAuth 200 with scope: "openid" on incident_reviews.read is caught immediately as
    //     TokenFailure::ScopeDenied without sending the un-scoped token to /incidents/reviews.
    let fake_openid_reviews = FakePagerduty::start().await;
    fake_openid_reviews.serve_all_covered(now);
    fake_openid_reviews.set_reviews_token_pages(vec![Page::ok(json!({
        "access_token": REVIEWS_ACCESS_TOKEN,
        "scope": "openid",
        "token_type": "bearer",
        "expires_in": 86400
    }))]);
    let config_openid_reviews = Config::fixture_oauth(
        "northwind",
        Region::Us,
        "northwind",
        fake_openid_reviews.origin.clone(),
        fake_openid_reviews.origin.clone(),
        CLIENT_ID,
        sec_path.clone(),
    );
    let run_openid_reviews = observe(&config_openid_reviews, &settings, deadline_in(10)).await;
    assert_eq!(
        run_openid_reviews.receipt.inputs.missing_scopes,
        vec![SCOPE_INCIDENT_REVIEWS.to_owned()]
    );
    assert_eq!(
        run_openid_reviews
            .receipt
            .assessments
            .service_coverage
            .outcome,
        Outcome::Passed
    );
    assert_eq!(
        run_openid_reviews
            .receipt
            .assessments
            .incident_timings
            .outcome,
        Outcome::Passed
    );
    assert_eq!(
        run_openid_reviews
            .receipt
            .assessments
            .post_incident_reviews
            .outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        run_openid_reviews
            .receipt
            .assessments
            .post_incident_reviews
            .coverage_reasons,
        vec![CoverageReason::MissingPermission]
    );
    assert_eq!(
        run_openid_reviews.receipt.assessments.audit_trail.outcome,
        Outcome::Passed
    );
    assert_eq!(fake_openid_reviews.hits(REVIEWS_FIRST_PAGE), 0);
    assert_eq!(fake_openid_reviews.hits(ACTION_ITEMS_FIRST_PAGE), 0);

    // 2b. OAuth 200 with scope: "openid" on CORE_OAUTH_SCOPES is caught immediately as
    //     ScopeDenied without calling any of the 6 core endpoints, while isolated audit succeeds.
    let fake_openid_core = FakePagerduty::start().await;
    fake_openid_core.serve_all_covered(now);
    fake_openid_core.set_core_token_pages(vec![Page::ok(json!({
        "access_token": ACCESS_TOKEN,
        "scope": "openid",
        "token_type": "bearer",
        "expires_in": 86400
    }))]);
    let config_openid_core = Config::fixture_oauth(
        "northwind",
        Region::Us,
        "northwind",
        fake_openid_core.origin.clone(),
        fake_openid_core.origin.clone(),
        CLIENT_ID,
        sec_path.clone(),
    );
    let run_openid_core = observe(&config_openid_core, &settings, deadline_in(10)).await;
    assert_eq!(run_openid_core.failure, None);
    assert_eq!(run_openid_core.health.state, HealthState::Degraded);
    assert_eq!(
        run_openid_core.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    for scope in CORE_OAUTH_SCOPES {
        assert!(
            run_openid_core
                .receipt
                .inputs
                .missing_scopes
                .iter()
                .any(|recorded| recorded == scope),
            "expected core scope {scope} to be recorded missing"
        );
    }
    assert!(
        !run_openid_core
            .receipt
            .inputs
            .missing_scopes
            .iter()
            .any(|recorded| recorded == SCOPE_INCIDENT_REVIEWS || recorded == SCOPE_AUDIT_RECORDS)
    );
    assert_eq!(fake_openid_core.hits(SERVICES_FIRST_PAGE), 0);
    assert_eq!(fake_openid_core.hits(POLICIES_FIRST_PAGE), 0);
    assert_eq!(fake_openid_core.hits(SCHEDULES_FIRST_PAGE), 0);
    assert_eq!(fake_openid_core.hits(ONCALLS_FIRST_PAGE), 0);
    assert_eq!(fake_openid_core.hits(USERS_FIRST_PAGE), 0);
    assert_eq!(fake_openid_core.hits(INCIDENTS_FIRST_PAGE), 0);
    assert_eq!(
        run_openid_core.receipt.assessments.audit_trail.outcome,
        Outcome::Passed
    );

    // Empty scope string ("") is also rejected directly as ScopeDenied.
    let fake_empty_scope = FakePagerduty::start().await;
    fake_empty_scope.set_core_token_pages(vec![Page::ok(json!({
        "access_token": ACCESS_TOKEN,
        "scope": "",
        "token_type": "bearer",
        "expires_in": 86400
    }))]);
    let client = PagerdutyClient::new(
        fake_empty_scope.origin.clone(),
        fake_empty_scope.origin.clone(),
    )
    .unwrap();
    let secret = SecretValue::new(CLIENT_SECRET).unwrap();
    assert_eq!(
        client
            .core_oauth_token(Region::Us, "northwind", CLIENT_ID, &secret, deadline_in(10))
            .await
            .unwrap_err(),
        TokenFailure::ScopeDenied
    );

    // 3. OAuth 200 with partial core scope (5 of 6 granted; users.read omitted) marks only
    //    users.read missing without hitting /users, while Rules 2, 3, and 4 pass cleanly.
    let fake_partial = FakePagerduty::start().await;
    fake_partial.serve_all_covered(now);
    let partial_scope = format!(
        "as_account-us.northwind {SCOPE_SERVICES} {SCOPE_ESCALATION_POLICIES} {SCOPE_SCHEDULES} {SCOPE_ONCALLS} {SCOPE_INCIDENTS}"
    );
    fake_partial.set_core_token_pages(vec![Page::ok(json!({
        "access_token": ACCESS_TOKEN,
        "scope": partial_scope,
        "token_type": "bearer",
        "expires_in": 86400
    }))]);
    let config_partial = Config::fixture_oauth(
        "northwind",
        Region::Us,
        "northwind",
        fake_partial.origin.clone(),
        fake_partial.origin.clone(),
        CLIENT_ID,
        sec_path,
    );
    let run_partial = observe(&config_partial, &settings, deadline_in(10)).await;
    assert_eq!(
        run_partial.receipt.inputs.missing_scopes,
        vec![SCOPE_USERS.to_owned()]
    );
    assert_eq!(
        run_partial.receipt.inputs.users_error,
        Some(SourceError::ScopeDenied)
    );
    assert_eq!(fake_partial.hits(USERS_FIRST_PAGE), 0);
    assert_eq!(
        run_partial.receipt.assessments.service_coverage.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        run_partial
            .receipt
            .assessments
            .service_coverage
            .coverage_reasons,
        vec![CoverageReason::MissingPermission]
    );
    assert_eq!(
        run_partial.receipt.assessments.incident_timings.outcome,
        Outcome::Passed
    );
    assert_eq!(
        run_partial
            .receipt
            .assessments
            .post_incident_reviews
            .outcome,
        Outcome::Passed
    );
    assert_eq!(
        run_partial.receipt.assessments.audit_trail.outcome,
        Outcome::Passed
    );
}

#[tokio::test]
async fn receipt_and_portable_exports_exclude_emails_and_unused_pii_fields() {
    let now = Utc::now().trunc_subsecs(0);
    let fake = FakePagerduty::start().await;
    fake.serve_all_covered(now);

    // Populate every dropped field across every endpoint with distinct sentinels.
    fake.set(
        POLICIES_FIRST_PAGE,
        vec![Page::ok(classic_page(
            "escalation_policies",
            vec![
                json!({
                    "id": "PEPOL1",
                    "name": "Primary Checkout Escalation",
                    "summary": "Primary Checkout Escalation",
                    "escalation_rules": [{
                        "id": "ER_SENTINEL",
                        "escalation_delay_in_minutes": 42,
                        "targets": [{
                            "id": "PSCHED1",
                            "type": "schedule_reference",
                            "summary": "Checkout Primary"
                        }]
                    }]
                }),
                json!({
                    "id": "PEPOL2",
                    "name": "Payments Shift Escalation",
                    "summary": "Payments Shift Escalation",
                    "escalation_rules": [{
                        "id": "ER_SENTINEL_2",
                        "escalation_delay_in_minutes": 30,
                        "targets": [{
                            "id": "PV3SCHED2",
                            "type": "schedule_v3_reference",
                            "summary": "Payments Shifts v3"
                        }]
                    }]
                }),
            ],
            false,
            Some(2),
        ))],
    );
    fake.set(
        SCHEDULES_FIRST_PAGE,
        vec![Page::ok(classic_page(
            "schedules",
            vec![json!({
                "id": "PSCHED1",
                "name": "Checkout Primary",
                "summary": "Checkout Primary",
                "time_zone": "America/Los_Angeles",
                "users": [{
                    "id": "PUSER_ROSTER",
                    "summary": "Sentinel Roster Member"
                }]
            })],
            false,
            Some(1),
        ))],
    );
    fake.set(
        ONCALLS_FIRST_PAGE,
        vec![Page::ok(classic_page(
            "oncalls",
            vec![
                json!({
                    "escalation_policy": { "id": "PEPOL1", "summary": "Sentinel Oncall EP" },
                    "escalation_level": 1,
                    "schedule": { "id": "PSCHED1", "type": "schedule_reference", "summary": "Checkout Primary" },
                    "user": { "id": "PUSER1", "summary": "Priya Nair" },
                    "start": (now - ChronoDuration::hours(2)).to_rfc3339(),
                    "end": (now + ChronoDuration::hours(6)).to_rfc3339()
                }),
                json!({
                    "escalation_policy": { "id": "PEPOL2", "summary": "Sentinel Oncall EP 2" },
                    "escalation_level": 1,
                    "schedule": { "id": "PV3SCHED2", "type": "schedule_v3_reference", "summary": "Payments Shifts v3" },
                    "user": { "id": "PUSER_ANON", "summary": "" },
                    "start": (now - ChronoDuration::hours(1)).to_rfc3339(),
                    "end": (now + ChronoDuration::hours(7)).to_rfc3339()
                }),
            ],
            false,
            Some(2),
        ))],
    );
    fake.set(
        USERS_FIRST_PAGE,
        vec![Page::ok(classic_page(
            "users",
            vec![
                json!({
                    "id": "PUSER1",
                    "name": "Priya Nair",
                    "summary": "Priya Nair",
                    "email": "sentinel-responder@northwind.example",
                    "role": "sentinel_role_owner"
                }),
                json!({
                    "id": "PUSER_ANON",
                    "name": "",
                    "summary": null,
                    "email": "nameless-email@northwind.example",
                    "role": "sentinel_anon_role"
                }),
            ],
            false,
            Some(2),
        ))],
    );

    let inc1_created = now - ChronoDuration::hours(6);
    let inc1_ack = inc1_created + ChronoDuration::minutes(4);
    let inc1_resolved = now - ChronoDuration::hours(5);
    let inc2_created = now - ChronoDuration::hours(2);
    let inc2_ack = inc2_created + ChronoDuration::minutes(3);
    fake.set(
        INCIDENTS_FIRST_PAGE,
        vec![Page::ok(classic_page(
            "incidents",
            vec![
                incident_json(
                    "PINC1",
                    101,
                    "Checkout latency spike",
                    "resolved",
                    "high",
                    Some(("PPRIO1", Some("P1"), Some("P1 - Critical"))),
                    Some(("PSVC1", "Checkout API")),
                    inc1_created,
                    Some(inc1_resolved),
                    vec![],
                ),
                json!({
                    "id": "PINC2",
                    "incident_number": 102,
                    "title": "Worker queue warning",
                    "summary": "[#102] Worker queue warning",
                    "status": "acknowledged",
                    "urgency": "low",
                    "priority": { "id": "PPRIO3", "name": "P3", "summary": "P3 - Minor" },
                    "service": { "id": "PSVC2", "summary": "Payments Worker" },
                    "created_at": inc2_created.to_rfc3339(),
                    "resolved_at": null,
                    "last_status_change_at": "2026-12-08T11:22:33Z",
                    "acknowledgements": [{
                        "at": inc2_ack.to_rfc3339(),
                        "acknowledger": {
                            "id": "PUSER_ACK",
                            "summary": "Sentinel Acknowledger"
                        }
                    }]
                }),
            ],
            false,
            Some(2),
        ))],
    );
    fake.set(
        &log_entries_first_page("PINC1"),
        vec![Page::ok(classic_page(
            "log_entries",
            vec![
                log_entry_json("PLOG1", "trigger_log_entry", inc1_created),
                log_entry_json("PLOG2", "acknowledge_log_entry", inc1_ack),
                log_entry_json("PLOG3", "resolve_log_entry", inc1_resolved),
            ],
            false,
            Some(3),
        ))],
    );
    fake.set(
        REVIEWS_FIRST_PAGE,
        vec![Page::ok(cursor_page(
            "incident_reviews",
            vec![json!({
                "id": "PRVW1",
                "incident_id": "PINC1",
                "title": "Sentinel Review Title",
                "status": "completed",
                "created_at": (inc1_resolved + ChronoDuration::minutes(15)).to_rfc3339(),
                "updated_at": "2026-12-08T12:34:56Z",
                "completed_at": (inc1_resolved + ChronoDuration::hours(2)).to_rfc3339(),
                "action_item_count": 1,
                "completed_action_item_count": 1
            })],
            Some(false),
            None,
        ))],
    );
    fake.set(
        ACTION_ITEMS_FIRST_PAGE,
        vec![Page::ok(cursor_page(
            "action_items",
            vec![json!({
                "id": "PAI1",
                "incident_id": "PINC1",
                "name": "Sentinel Action Name",
                "status": "completed",
                "priority": "sentinel_priority",
                "assignee": "Sentinel Assignee",
                "due_at": "2026-12-20T00:00:00Z",
                "completed_at": (inc1_resolved + ChronoDuration::hours(1)).to_rfc3339(),
                "created_at": (inc1_resolved + ChronoDuration::minutes(30)).to_rfc3339()
            })],
            Some(false),
            None,
        ))],
    );
    fake.set(
        AUDIT_RECORDS_FIRST_PAGE,
        vec![Page::ok(cursor_page(
            "records",
            vec![json!({
                "id": "PAUD1",
                "execution_time": (now - ChronoDuration::minutes(30)).to_rfc3339(),
                "action": "sentinel.user.update",
                "root_resource": {
                    "id": "PAUD_TARGET",
                    "type": "user_reference",
                    "summary": "Sentinel Audit Target"
                }
            })],
            None,
            None,
        ))],
    );

    let (_key_dir, key_path) = api_key_file();
    let config = Config::fixture_api_key(
        "northwind",
        Region::Us,
        Some("northwind"),
        fake.origin.clone(),
        key_path,
    );
    let settings = RuleSettings::defaults();
    let collected = observe(&config, &settings, deadline_in(10)).await;

    // 1. GET /incidents does not send include[]=acknowledgers.
    let incidents_req = fake
        .requests()
        .into_iter()
        .find_map(|(path, _)| path.starts_with("/incidents?").then_some(path))
        .expect("GET /incidents request recorded");
    assert!(!incidents_req.contains("acknowledgers"));
    assert!(incidents_req.contains("include%5B%5D=priorities"));

    // 2. Receipt JSON excludes all sentinel values and dropped keys.
    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let receipt_val = serde_json::to_value(&collected.receipt).unwrap();
    let sentinels = [
        "sentinel-responder@northwind.example",
        "nameless-email@northwind.example",
        "@northwind.example",
        "sentinel_role_owner",
        "sentinel_anon_role",
        "America/Los_Angeles",
        "Sentinel Roster Member",
        "PUSER_ROSTER",
        "Sentinel Acknowledger",
        "PUSER_ACK",
        "2026-12-08T11:22:33Z",
        "Sentinel Review Title",
        "2026-12-08T12:34:56Z",
        "Sentinel Action Name",
        "sentinel_priority",
        "Sentinel Assignee",
        "2026-12-20T00:00:00Z",
        "sentinel.user.update",
        "Sentinel Audit Target",
        "PAUD_TARGET",
        "ER_SENTINEL",
        "Sentinel Oncall EP",
    ];
    for sentinel in sentinels {
        assert!(
            !receipt_json.contains(sentinel),
            "Receipt JSON must not contain dropped sentinel {sentinel:?}"
        );
    }
    for dropped_key in [
        "\"email\":",
        "\"userRole\":",
        "\"timeZone\":",
        "\"acknowledgerId\":",
        "\"acknowledgerSummary\":",
        "\"assignee\":",
        "\"dueAt\":",
        "\"rootResourceId\":",
        "\"rootResourceKind\":",
        "\"rootResourceSummary\":",
        "\"lastStatusChangeAt\":",
        "\"escalationDelayInMinutes\":",
        "\"scheduleKind\":",
        "\"updatedAt\":",
        "\"action\":",
    ] {
        assert!(
            !receipt_json.contains(dropped_key),
            "Receipt JSON must not contain dropped key {dropped_key}"
        );
    }
    assert!(receipt_val["inputs"]["schedules"][0].get("users").is_none());
    assert!(
        receipt_val["inputs"]["oncalls"][0]
            .get("escalationPolicySummary")
            .is_none()
    );
    assert!(
        receipt_val["inputs"]["escalationPolicies"][0]["escalationRules"][0]
            .get("id")
            .is_none()
    );
    assert!(
        receipt_val["inputs"]["incidentReviews"][0]
            .get("title")
            .is_none()
    );
    assert!(
        receipt_val["inputs"]["actionItems"][0]
            .get("name")
            .is_none()
    );
    assert!(
        receipt_val["inputs"]["actionItems"][0]
            .get("priority")
            .is_none()
    );

    // 3. Nameless on-call responder resolves strictly to opaque ID "PUSER_ANON" (never email).
    let anon_row = collected
        .receipt
        .assessments
        .service_coverage
        .services
        .iter()
        .find(|row| row.service_id == "PSVC2")
        .expect("PSVC2 evaluated");
    assert_eq!(anon_row.status, ServiceCoverageStatus::Covered);
    assert_eq!(
        anon_row.current_responder_name.as_deref(),
        Some("PUSER_ANON")
    );

    // 4. All 4 contract CheckResults & portable::Bundle exports exclude emails and sentinels.
    let checks = [
        service_coverage_result(
            "northwind",
            &config.target_id(),
            &config.target_name(),
            &collected.receipt.inputs,
            &collected.receipt.assessments.service_coverage,
            collected.started_at,
        ),
        incident_timings_result(
            "northwind",
            &config.target_id(),
            &config.target_name(),
            &collected.receipt.inputs,
            &collected.receipt.assessments.incident_timings,
            &collected.settings.incident_timings,
            collected.started_at,
        ),
        post_incident_reviews_result(
            "northwind",
            &config.target_id(),
            &config.target_name(),
            &collected.receipt.inputs,
            &collected.receipt.assessments.post_incident_reviews,
            &collected.settings.post_incident_reviews,
            collected.started_at,
        ),
        audit_trail_result(
            "northwind",
            &config.target_id(),
            &config.target_name(),
            &collected.receipt.inputs,
            &collected.receipt.assessments.audit_trail,
            collected.started_at,
        ),
    ];
    assert!(
        checks[0]
            .observations()
            .iter()
            .any(|obs| obs.detail.contains("PUSER_ANON"))
    );
    for check in &checks {
        let bundle = portable::export("northwind", check).unwrap();
        let verified = bundle.replay_judged(RULES, &JUDGES).unwrap();
        assert_eq!(verified.outcome, ContractOutcome::Passed);
        let serialized = serde_json::to_string(&bundle).unwrap();
        for sentinel in sentinels {
            assert!(
                !serialized.contains(sentinel),
                "portable export for {} must not contain {sentinel:?}",
                check.collection().rule.id
            );
        }
    }
}

#[tokio::test]
async fn wait_for_retry_honors_ratelimit_reset_retry_after_and_http_dates() {
    let backoff = Duration::from_millis(50);

    // ratelimit-reset relative seconds take precedence over Retry-After.
    let mut headers = header::HeaderMap::new();
    headers.insert("ratelimit-reset", "3".parse().unwrap());
    headers.insert(header::RETRY_AFTER, "9".parse().unwrap());
    assert_eq!(wait_for_retry(&headers, backoff, 2), Duration::from_secs(3));

    // ratelimit-reset: "0" falls through to Retry-After.
    let mut zero_reset = header::HeaderMap::new();
    zero_reset.insert("ratelimit-reset", "0".parse().unwrap());
    zero_reset.insert(header::RETRY_AFTER, "7".parse().unwrap());
    assert_eq!(
        wait_for_retry(&zero_reset, backoff, 2),
        Duration::from_secs(7)
    );

    // Non-numeric ratelimit-reset without Retry-After falls through to exponential backoff.
    let mut bad_reset = header::HeaderMap::new();
    bad_reset.insert("ratelimit-reset", "invalid".parse().unwrap());
    assert_eq!(
        wait_for_retry(&bad_reset, backoff, 2),
        Duration::from_millis(200)
    );

    // retry_after handles delay-seconds, IMF-fixdate HTTP-dates, past dates, and malformed values.
    let now = DateTime::parse_from_rfc3339("2015-10-21T07:28:00Z")
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(retry_after("7", now), Some(Duration::from_secs(7)));
    assert_eq!(
        retry_after("Wed, 21 Oct 2015 07:28:15 GMT", now),
        Some(Duration::from_secs(15))
    );
    assert_eq!(
        retry_after("Wed, 21 Oct 2015 07:27:00 GMT", now),
        Some(Duration::ZERO)
    );
    assert_eq!(retry_after("not-a-valid-retry-after", now), None);

    // Retry-After exceeding the run deadline returns RateLimited immediately without sleeping.
    let fake = FakePagerduty::start().await;
    fake.set(
        SERVICES_FIRST_PAGE,
        vec![
            Page::pd_error(StatusCode::TOO_MANY_REQUESTS, 2020, "Rate limit exceeded")
                .header("retry-after", "30"),
        ],
    );
    fake.set_token_pages(vec![
        Page::json_status(StatusCode::TOO_MANY_REQUESTS, json!({})).header("retry-after", "30"),
    ]);
    let client = PagerdutyClient::new(fake.origin.clone(), fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(5));
    let auth = AuthHeader::from_api_key(&SecretValue::new(API_KEY).unwrap()).unwrap();
    let url = fake
        .origin
        .join(SERVICES_FIRST_PAGE)
        .expect("valid services URL");

    let start_api = std::time::Instant::now();
    let api_err = client
        .get_json_bytes(
            url,
            &auth,
            tokio::time::Instant::now() + Duration::from_millis(300),
        )
        .await
        .unwrap_err();
    assert_eq!(api_err, SourceError::RateLimited);
    assert!(start_api.elapsed() < Duration::from_secs(2));
    assert_eq!(fake.hits(SERVICES_FIRST_PAGE), 1);

    let secret = SecretValue::new(CLIENT_SECRET).unwrap();
    let start_oauth = std::time::Instant::now();
    let oauth_err = client
        .core_oauth_token(
            Region::Us,
            "northwind",
            CLIENT_ID,
            &secret,
            tokio::time::Instant::now() + Duration::from_millis(300),
        )
        .await
        .unwrap_err();
    assert_eq!(oauth_err, TokenFailure::RateLimited);
    assert!(start_oauth.elapsed() < Duration::from_secs(2));
    assert_eq!(fake.token_hits(), 1);
}

#[tokio::test]
async fn observe_surfaces_persistent_429_as_degraded_rate_limit() {
    let settings = RuleSettings::defaults();

    // 1. Persistent 429 on /oncalls exhausts retries -> Degraded(RateLimit) & Rule 1
    //    InsufficientEvidence(RateLimit) while independent Rules 2-4 still pass.
    let fake_api = FakePagerduty::start().await;
    fake_api.serve_all_covered(Utc::now());
    fake_api.set(
        ONCALLS_FIRST_PAGE,
        vec![
            Page::pd_error(StatusCode::TOO_MANY_REQUESTS, 2020, "Rate limit exceeded")
                .header("retry-after", "0"),
        ],
    );
    let (_key_dir, key_path) = api_key_file();
    let key_config = Config::fixture_api_key_with_backoff(
        "northwind",
        Region::Us,
        Some("northwind"),
        fake_api.origin.clone(),
        key_path,
        Duration::from_millis(5),
    );
    let api_run = observe(&key_config, &settings, deadline_in(10)).await;
    assert_eq!(api_run.failure, None);
    assert_eq!(api_run.health.state, HealthState::Degraded);
    assert_eq!(api_run.health.reason, Some(CoverageReason::RateLimit));
    assert_eq!(
        api_run.receipt.inputs.oncalls_error,
        Some(SourceError::RateLimited)
    );
    assert_eq!(
        api_run.receipt.assessments.service_coverage.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        api_run
            .receipt
            .assessments
            .service_coverage
            .coverage_reasons,
        vec![CoverageReason::RateLimit]
    );
    assert_eq!(
        fake_api.hits(ONCALLS_FIRST_PAGE),
        usize::try_from(BACKOFF_DOUBLINGS).unwrap() + 2
    );
    assert_eq!(
        api_run.receipt.assessments.incident_timings.outcome,
        Outcome::Passed
    );
    assert_eq!(
        api_run.receipt.assessments.post_incident_reviews.outcome,
        Outcome::Passed
    );
    assert_eq!(
        api_run.receipt.assessments.audit_trail.outcome,
        Outcome::Passed
    );

    // 2. Persistent 429 on /oauth/token -> Failure::RateLimited, Degraded(RateLimit), and all 4
    //    rules InsufficientEvidence(RateLimit).
    let fake_oauth = FakePagerduty::start().await;
    fake_oauth.set_token_pages(vec![
        Page::json_status(StatusCode::TOO_MANY_REQUESTS, json!({})).header("retry-after", "0"),
    ]);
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
    let oauth_run = observe(&oauth_config, &settings, deadline_in(10)).await;
    assert_eq!(oauth_run.failure, Some(Failure::RateLimited));
    assert_eq!(oauth_run.health.state, HealthState::Degraded);
    assert_eq!(oauth_run.health.reason, Some(CoverageReason::RateLimit));
    assert_eq!(
        oauth_run.receipt.assessments.service_coverage.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        oauth_run
            .receipt
            .assessments
            .service_coverage
            .coverage_reasons,
        vec![CoverageReason::RateLimit]
    );
    assert_eq!(
        oauth_run.receipt.assessments.incident_timings.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        oauth_run
            .receipt
            .assessments
            .incident_timings
            .coverage_reasons,
        vec![CoverageReason::RateLimit]
    );
    assert_eq!(
        oauth_run.receipt.assessments.post_incident_reviews.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        oauth_run
            .receipt
            .assessments
            .post_incident_reviews
            .coverage_reasons,
        vec![CoverageReason::RateLimit]
    );
    assert_eq!(
        oauth_run.receipt.assessments.audit_trail.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        oauth_run.receipt.assessments.audit_trail.coverage_reasons,
        vec![CoverageReason::RateLimit]
    );
}

#[test]
fn is_official_origin_rejects_non_https_spoofed_hosts_userinfo_ports_paths_queries_and_fragments() {
    let api_allowed = [US_API_ORIGIN, EU_API_ORIGIN];
    let token_allowed = [OAUTH_TOKEN_ORIGIN];

    for ok in [
        "https://api.pagerduty.com",
        "https://api.pagerduty.com/",
        "https://api.eu.pagerduty.com",
    ] {
        let url = Url::parse(ok).unwrap();
        assert!(is_official_origin(&url, &api_allowed), "should accept {ok}");
    }
    assert!(is_official_origin(
        &Url::parse("https://identity.pagerduty.com").unwrap(),
        &token_allowed
    ));

    for bad in [
        "http://api.pagerduty.com",
        "https://api.pagerduty.com.evil.example",
        "https://evil@api.pagerduty.com",
        "https://user:pass@api.pagerduty.com",
        "https://api.pagerduty.com:8443",
        "https://api.pagerduty.com/v2",
        "https://api.pagerduty.com/?x=1",
        "https://api.pagerduty.com/#frag",
    ] {
        let url = Url::parse(bad).unwrap();
        assert!(
            !is_official_origin(&url, &api_allowed),
            "should reject API origin {bad}"
        );
    }

    for bad_token in [
        "http://identity.pagerduty.com",
        "https://identity.pagerduty.com.evil.example",
        "https://evil@identity.pagerduty.com",
        "https://identity.pagerduty.com:8443",
        "https://identity.pagerduty.com/oauth/token",
        "https://identity.pagerduty.com/?x=1",
        "https://identity.pagerduty.com/#frag",
    ] {
        let url = Url::parse(bad_token).unwrap();
        assert!(
            !is_official_origin(&url, &token_allowed),
            "should reject OAuth origin {bad_token}"
        );
    }
}

#[tokio::test]
async fn observe_drops_unused_fields_accepts_missing_ones_and_replays_legacy_receipt() {
    let now = Utc::now().trunc_subsecs(0);
    let fake = FakePagerduty::start().await;
    fake.serve_all_covered(now);

    let inc_created = now - ChronoDuration::hours(6);
    let inc_ack = inc_created + ChronoDuration::minutes(4);
    let inc_resolved = now - ChronoDuration::hours(5);

    // 1. PagerDuty payloads omitting priority.id, incident_reviews[].created_at, and
    //    action_items[].created_at must succeed and pass all four checks.
    fake.set(
        INCIDENTS_FIRST_PAGE,
        vec![Page::ok(classic_page(
            "incidents",
            vec![json!({
                "id": "PINC1",
                "incident_number": 101,
                "title": "Checkout latency spike",
                "summary": "[#101] Checkout latency spike",
                "status": "resolved",
                "urgency": "high",
                "priority": { "name": "P1", "summary": "P1 - Critical" },
                "service": { "id": "PSVC1", "summary": "Checkout API" },
                "created_at": inc_created.to_rfc3339(),
                "resolved_at": inc_resolved.to_rfc3339(),
                "acknowledgements": []
            })],
            false,
            Some(1),
        ))],
    );
    fake.set(
        &log_entries_first_page("PINC1"),
        vec![Page::ok(classic_page(
            "log_entries",
            vec![
                log_entry_json("PLOG1", "trigger_log_entry", inc_created),
                log_entry_json("PLOG2", "acknowledge_log_entry", inc_ack),
                log_entry_json("PLOG3", "resolve_log_entry", inc_resolved),
            ],
            false,
            Some(3),
        ))],
    );
    fake.set(
        REVIEWS_FIRST_PAGE,
        vec![Page::ok(cursor_page(
            "incident_reviews",
            vec![json!({
                "id": "PRVW1",
                "incident_id": "PINC1",
                "status": "completed",
                "completed_at": (inc_resolved + ChronoDuration::hours(2)).to_rfc3339(),
                "action_item_count": 1,
                "completed_action_item_count": 1
            })],
            Some(false),
            None,
        ))],
    );
    fake.set(
        ACTION_ITEMS_FIRST_PAGE,
        vec![Page::ok(cursor_page(
            "action_items",
            vec![json!({
                "id": "PAI1",
                "incident_id": "PINC1",
                "status": "completed",
                "completed_at": (inc_resolved + ChronoDuration::hours(1)).to_rfc3339()
            })],
            Some(false),
            None,
        ))],
    );

    let (_key_dir, key_path) = api_key_file();
    let config = Config::fixture_api_key(
        "northwind",
        Region::Us,
        Some("northwind"),
        fake.origin.clone(),
        key_path,
    );
    let settings = RuleSettings::defaults();
    let omitted = observe(&config, &settings, deadline_in(10)).await;
    assert_eq!(omitted.failure, None);
    assert_eq!(omitted.health.state, HealthState::Verified);
    assert!(omitted.receipt.inputs.source_errors().is_empty());
    assert_eq!(omitted.receipt.inputs.incidents_error, None);
    assert_eq!(omitted.receipt.inputs.reviews_error, None);
    assert_eq!(omitted.receipt.inputs.action_items_error, None);
    assert_eq!(
        omitted.receipt.assessments.service_coverage.outcome,
        Outcome::Passed
    );
    assert_eq!(
        omitted.receipt.assessments.incident_timings.outcome,
        Outcome::Passed
    );
    assert_eq!(
        omitted.receipt.assessments.post_incident_reviews.outcome,
        Outcome::Passed
    );
    assert_eq!(
        omitted.receipt.assessments.audit_trail.outcome,
        Outcome::Passed
    );
    assert_eq!(
        omitted.receipt.inputs.incidents[0].priority_name.as_deref(),
        Some("P1")
    );
    assert_eq!(
        omitted.receipt.replay(&settings),
        omitted.receipt.assessments
    );

    let mut custom_settings = settings.clone();
    custom_settings.post_incident_reviews =
        Settings::defaults(POST_INCIDENT_REVIEWS_PARAMETERS.parameters).with_for(
            POST_INCIDENT_REVIEWS_PARAMETERS.parameters,
            MAJOR_INCIDENT_PRIORITIES.key,
            ParamValue::Names {
                names: vec!["P1".to_owned()],
            },
        );
    let custom_replay = omitted.receipt.replay(&custom_settings);
    assert_eq!(custom_replay.post_incident_reviews.outcome, Outcome::Passed);
    assert_eq!(custom_replay.post_incident_reviews.major_incidents, 1);

    // 2. When PagerDuty includes the three unused fields, serialized receipts keep none of them.
    fake.set(
        INCIDENTS_FIRST_PAGE,
        vec![Page::ok(classic_page(
            "incidents",
            vec![json!({
                "id": "PINC1",
                "incident_number": 101,
                "title": "Checkout latency spike",
                "summary": "[#101] Checkout latency spike",
                "status": "resolved",
                "urgency": "high",
                "priority": {
                    "id": "PPRIO_SENTINEL_UNUSED",
                    "name": "P1",
                    "summary": "P1 - Critical"
                },
                "service": { "id": "PSVC1", "summary": "Checkout API" },
                "created_at": inc_created.to_rfc3339(),
                "resolved_at": inc_resolved.to_rfc3339(),
                "acknowledgements": []
            })],
            false,
            Some(1),
        ))],
    );
    fake.set(
        REVIEWS_FIRST_PAGE,
        vec![Page::ok(cursor_page(
            "incident_reviews",
            vec![json!({
                "id": "PRVW1",
                "incident_id": "PINC1",
                "status": "completed",
                "created_at": "2026-11-11T01:02:03Z",
                "completed_at": (inc_resolved + ChronoDuration::hours(2)).to_rfc3339(),
                "action_item_count": 1,
                "completed_action_item_count": 1
            })],
            Some(false),
            None,
        ))],
    );
    fake.set(
        ACTION_ITEMS_FIRST_PAGE,
        vec![Page::ok(cursor_page(
            "action_items",
            vec![json!({
                "id": "PAI1",
                "incident_id": "PINC1",
                "status": "completed",
                "created_at": "2026-11-12T04:05:06Z",
                "completed_at": (inc_resolved + ChronoDuration::hours(1)).to_rfc3339()
            })],
            Some(false),
            None,
        ))],
    );

    let populated = observe(&config, &settings, deadline_in(10)).await;
    assert_eq!(populated.failure, None);
    assert!(populated.receipt.inputs.source_errors().is_empty());
    let receipt_json = serde_json::to_string(&populated.receipt).unwrap();
    let receipt_val = serde_json::to_value(&populated.receipt).unwrap();
    assert!(
        receipt_val["inputs"]["incidents"][0]
            .get("priorityId")
            .is_none()
    );
    assert!(
        receipt_val["inputs"]["incidents"][0]
            .get("createdAt")
            .is_some()
    );
    assert!(
        receipt_val["inputs"]["incidentReviews"][0]
            .get("createdAt")
            .is_none()
    );
    assert!(
        receipt_val["inputs"]["actionItems"][0]
            .get("createdAt")
            .is_none()
    );
    for sentinel in [
        "\"priorityId\":",
        "PPRIO_SENTINEL_UNUSED",
        "2026-11-11T01:02:03Z",
        "2026-11-12T04:05:06Z",
    ] {
        assert!(
            !receipt_json.contains(sentinel),
            "serialized receipt must not retain {sentinel:?}"
        );
    }

    // 3. Previously stored receipts carrying the three legacy fields still deserialize and replay.
    let mut legacy_val = receipt_val;
    legacy_val["inputs"]["incidents"][0]["priorityId"] = json!("PPRIO_LEGACY");
    legacy_val["inputs"]["incidentReviews"][0]["createdAt"] = json!("2026-11-11T01:02:03Z");
    legacy_val["inputs"]["actionItems"][0]["createdAt"] = json!("2026-11-12T04:05:06Z");
    let decoded: Receipt = serde_json::from_value(legacy_val)
        .expect("legacy stored receipt carrying removed fields must still deserialize");
    assert_eq!(decoded, populated.receipt);
    assert_eq!(decoded.replay(&settings), populated.receipt.assessments);
}

#[test]
fn scope_purposes_match_six_core_scopes_and_users_reads_names_only() {
    assert_eq!(SCOPE_PURPOSES.len(), 8);
    let core_scopes: Vec<&str> = SCOPE_PURPOSES
        .iter()
        .filter_map(|(scope, _, plan_gated)| (!*plan_gated).then_some(*scope))
        .collect();
    assert_eq!(core_scopes, CORE_OAUTH_SCOPES);

    let plan_gated_scopes: Vec<&str> = SCOPE_PURPOSES
        .iter()
        .filter_map(|(scope, _, plan_gated)| (*plan_gated).then_some(*scope))
        .collect();
    assert_eq!(
        plan_gated_scopes,
        vec![SCOPE_INCIDENT_REVIEWS, SCOPE_AUDIT_RECORDS]
    );

    let users_purpose = SCOPE_PURPOSES
        .iter()
        .find_map(|(scope, purpose, _)| (*scope == SCOPE_USERS).then_some(*purpose))
        .expect("users.read must appear in SCOPE_PURPOSES");
    let lower = users_purpose.to_ascii_lowercase();
    assert!(
        lower.contains("responder") && lower.contains("name"),
        "users.read purpose should describe resolving responder names: {users_purpose}"
    );
    for stale in ["details", "email", "role"] {
        assert!(
            !lower.contains(stale),
            "users.read purpose must not claim {stale:?}: {users_purpose}"
        );
    }
}
