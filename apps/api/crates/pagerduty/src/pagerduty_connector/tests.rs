use std::time::Duration;

use axum::http::StatusCode;
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde_json::{Value, json};

use super::{
    AUDIT_TRAIL, Config, Failure, INCIDENT_TIMINGS, JUDGES, PARAMETER_INPUTS,
    POST_INCIDENT_REVIEWS, RULES,
    auth::{
        API_KEY_FILE, AuthHeader, AuthMode, CLIENT_ID as ENV_CLIENT_ID, CLIENT_SECRET_FILE,
        CORE_OAUTH_SCOPES, REGION, Region, SCOPE_AUDIT_RECORDS, SCOPE_ONCALLS, SUBDOMAIN,
        SecretValue, TokenFailure, WORKSPACE, build_oauth_scope, valid_subdomain,
    },
    client::{CLASSIC_PAGINATION_MAX_RECORDS, CursorPage, PagerdutyClient, classify_http_error},
    observe,
    rules::{
        ActionItem, AuditRecord, EscalationPolicy, EscalationRule, EscalationTarget,
        INCIDENT_LOOKBACK_DAYS, INCIDENT_TIMINGS_PARAMETERS, Incident, IncidentAcknowledgement,
        IncidentReview, IncidentTimingStatus, Inputs, JUDGE, MAJOR_INCIDENT_PRIORITIES, Oncall,
        Outcome, POST_INCIDENT_REVIEWS_PARAMETERS, RULE, Receipt, ReviewCheckStatus, RuleSettings,
        Schedule, Service, ServiceCoverageStatus, SourceError, User, audit_trail_result,
        evaluate_audit_trail, evaluate_incident_timings, evaluate_post_incident_reviews,
        evaluate_service_coverage, incident_timings_result, normalize_priority_names,
        post_incident_reviews_result, service_coverage_result,
    },
    run_complete,
    test_support::{
        ACCESS_TOKEN, ACTION_ITEMS_FIRST_PAGE, API_KEY, AUDIT_ACCESS_TOKEN,
        AUDIT_RECORDS_FIRST_PAGE, CLIENT_ID, CLIENT_SECRET, FakePagerduty, INCIDENTS_FIRST_PAGE,
        ONCALLS_FIRST_PAGE, POLICIES_FIRST_PAGE, Page, REVIEWS_FIRST_PAGE, SCHEDULES_FIRST_PAGE,
        SERVICES_FIRST_PAGE, USERS_FIRST_PAGE, api_key_file, audit_record_json, classic_page,
        client_secret_file, cursor_page, incident_json, log_entries_first_page, log_entry_json,
        secret_file_with, service_json,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CoverageReason, CoverageState, Outcome as ContractOutcome, health::HealthState, portable,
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
    assert_eq!(fake.token_hits(), 2);
    let oauth_receipt_json = serde_json::to_string(&collected_oauth.receipt).unwrap();
    assert!(!oauth_receipt_json.contains(CLIENT_SECRET));
    assert!(!oauth_receipt_json.contains(ACCESS_TOKEN));
    assert!(!oauth_receipt_json.contains(AUDIT_ACCESS_TOKEN));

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
        priority_id: None,
        priority_name: None,
        priority_summary: None,
        service_id: Some("PSVC1".to_owned()),
        service_summary: Some("Checkout API".to_owned()),
        created_at,
        resolved_at,
        last_status_change_at: resolved_at.or(Some(created_at)),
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
        acknowledger_id: Some("U1".to_owned()),
        acknowledger_summary: Some("Priya".to_owned()),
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
        title: Some("Major Review".to_owned()),
        status: "completed".to_owned(),
        created_at: t0 + ChronoDuration::hours(1),
        updated_at: Some(t0 + ChronoDuration::hours(2)),
        completed_at: Some(t0 + ChronoDuration::hours(2)),
        action_item_count: 1,
        completed_action_item_count: 1,
    }];
    incomplete_item_inputs.action_items = vec![ActionItem {
        id: "AI-1".to_owned(),
        incident_id: "INC-MAJOR".to_owned(),
        name: "Patch timeout".to_owned(),
        status: "incomplete".to_owned(),
        priority: Some("high".to_owned()),
        assignee: Some("Priya".to_owned()),
        due_at: None,
        // Even if completed_at were present, status == "incomplete" MUST fail!
        completed_at: Some(t0 + ChronoDuration::hours(2)),
        created_at: t0 + ChronoDuration::hours(1),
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
    inc_summary_fallback.priority_id = Some("PRIO-1".to_owned());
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
    inc_high_p3.priority_id = Some("PRIO-3".to_owned());
    inc_high_p3.priority_name = Some("P3".to_owned());
    custom_prio_inputs.incidents = vec![inc_summary_fallback, inc_high_p3];
    custom_prio_inputs.incident_reviews = vec![IncidentReview {
        id: "REV-SEV1".to_owned(),
        incident_id: "INC-SEV1".to_owned(),
        title: Some("SEV1 Review".to_owned()),
        status: "completed".to_owned(),
        created_at: t0 + ChronoDuration::hours(1),
        updated_at: Some(t0 + ChronoDuration::hours(2)),
        completed_at: Some(t0 + ChronoDuration::hours(2)),
        action_item_count: 1,
        completed_action_item_count: 1,
    }];
    custom_prio_inputs.action_items = vec![ActionItem {
        id: "AI-SEV1".to_owned(),
        incident_id: "INC-SEV1".to_owned(),
        name: "Add alert".to_owned(),
        status: "completed".to_owned(),
        priority: Some("high".to_owned()),
        assignee: Some("Priya".to_owned()),
        due_at: None,
        completed_at: Some(t0 + ChronoDuration::hours(2)),
        created_at: t0 + ChronoDuration::hours(1),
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
        title: None,
        status: "completed".to_owned(),
        created_at: t0 + ChronoDuration::hours(1),
        updated_at: None,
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
        title: None,
        status: "cancelled".to_owned(),
        created_at: t0 + ChronoDuration::hours(1),
        updated_at: None,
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
            title: None,
            status: "completed".to_owned(),
            created_at: t0 + ChronoDuration::hours(1),
            updated_at: None,
            completed_at: Some(t0 + ChronoDuration::hours(2)),
            action_item_count: 0,
            completed_action_item_count: 0,
        },
        IncidentReview {
            id: "REV-B".to_owned(),
            incident_id: "INC-MAJOR".to_owned(),
            title: None,
            status: "started".to_owned(),
            created_at: t0 + ChronoDuration::hours(1),
            updated_at: None,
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
    //    InsufficientEvidence(OutOfLicence) stating "not on this PagerDuty plan.", health is
    //    Degraded(OutOfLicence), and run_complete == true!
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
    assert_eq!(free_run.health.state, HealthState::Degraded);
    assert_eq!(free_run.health.reason, Some(CoverageReason::OutOfLicence));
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
            action: "service.update".to_owned(),
            root_resource_id: Some("PSVC1".to_owned()),
            root_resource_kind: Some("service".to_owned()),
            root_resource_summary: Some("Checkout API".to_owned()),
        },
        AuditRecord {
            id: "A2".to_owned(),
            execution_time: now - ChronoDuration::minutes(15),
            action: "escalation_policy.update".to_owned(),
            root_resource_id: Some("PEPOL1".to_owned()),
            root_resource_kind: Some("escalation_policy".to_owned()),
            root_resource_summary: Some("Primary".to_owned()),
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
                title: Some(format!("Post-Incident Review {idx:04}")),
                status: "completed".to_owned(),
                created_at: resolved + ChronoDuration::minutes(10),
                updated_at: Some(resolved + ChronoDuration::hours(1)),
                completed_at: Some(resolved + ChronoDuration::hours(1)),
                action_item_count: 1,
                completed_action_item_count: 1,
            });
            inputs.action_items.push(ActionItem {
                id: format!("PAI-{idx:04}"),
                incident_id: id,
                name: format!("Follow-up remediation task {idx:04}"),
                status: "completed".to_owned(),
                priority: Some("high".to_owned()),
                assignee: Some("Priya Nair".to_owned()),
                due_at: None,
                completed_at: Some(resolved + ChronoDuration::minutes(45)),
                created_at: resolved + ChronoDuration::minutes(15),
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
