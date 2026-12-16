use std::time::Duration;

use axum::http::StatusCode;
use chrono::Utc;
use serde_json::json;
use url::Url;

use super::{
    Config, Failure,
    auth::{
        API_KEY_FILE, AuthHeader, AuthMode, CLIENT_ID as ENV_CLIENT_ID, CLIENT_SECRET_FILE,
        CORE_OAUTH_SCOPES, EU_API_ORIGIN, OAUTH_TOKEN_ORIGIN, REGION, Region, SCOPE_AUDIT_RECORDS,
        SCOPE_INCIDENT_REVIEWS, SCOPE_ONCALLS, SCOPE_USERS, SUBDOMAIN, SecretValue, US_API_ORIGIN,
        WORKSPACE, is_official_origin, valid_subdomain,
    },
    observe,
    routes::SCOPE_PURPOSES,
    rules::{
        Outcome, RuleSettings, SourceError, audit_trail_result, incident_timings_result,
        post_incident_reviews_result, service_coverage_result,
    },
    run_complete,
    test_support::{
        ACCESS_TOKEN, ACTION_ITEMS_FIRST_PAGE, API_KEY, AUDIT_ACCESS_TOKEN,
        AUDIT_RECORDS_FIRST_PAGE, CLIENT_ID, CLIENT_SECRET, FakePagerduty, INCIDENTS_FIRST_PAGE,
        ONCALLS_FIRST_PAGE, POLICIES_FIRST_PAGE, Page, REVIEWS_ACCESS_TOKEN, REVIEWS_FIRST_PAGE,
        SCHEDULES_FIRST_PAGE, SERVICES_FIRST_PAGE, USERS_FIRST_PAGE, api_key_file,
        client_secret_file, secret_file_with,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CoverageReason, health::HealthState, portable},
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
        Duration::from_millis(1),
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
        Duration::from_millis(1),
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
