use std::time::Duration;

use axum::http::StatusCode;
use chrono::Utc;
use serde_json::json;
use url::Url;

use super::{
    Config, Failure,
    auth::{
        API_KEY_FILE, AuthHeader, AuthMode, CLIENT_ID as ENV_CLIENT_ID, CLIENT_SECRET_FILE,
        EU_API_ORIGIN, OAUTH_TOKEN_ORIGIN, REGION, Region, SCOPE_ONCALLS, SUBDOMAIN, SecretValue,
        US_API_ORIGIN, WORKSPACE, is_official_origin, valid_subdomain,
    },
    observe,
    rules::{
        MAJOR_INCIDENT_PRIORITIES, Outcome, POST_INCIDENT_REVIEWS_PARAMETERS, RuleSettings,
        audit_trail_result, incident_timings_result, post_incident_reviews_result,
        service_coverage_result,
    },
    run_complete,
    test_support::{
        ACCESS_TOKEN, ACTION_ITEMS_FIRST_PAGE, API_KEY, AUDIT_ACCESS_TOKEN,
        AUDIT_RECORDS_FIRST_PAGE, CLIENT_ID, CLIENT_SECRET, FakePagerduty, INCIDENTS_FIRST_PAGE,
        ONCALLS_FIRST_PAGE, POLICIES_FIRST_PAGE, PRIORITIES_FIRST_PAGE, Page, REVIEWS_ACCESS_TOKEN,
        REVIEWS_FIRST_PAGE, SCHEDULES_FIRST_PAGE, SERVICES_FIRST_PAGE, USERS_FIRST_PAGE,
        api_key_file, classic_page, client_secret_file, secret_file_with, service_json,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CoverageReason, health::HealthState, portable, untested::passes_once_stopped,
    },
    test_settings::Value as SettingValue,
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

    // PagerDuty resolves a merged incident without an acknowledgement; the one it went into
    // answers for it. Merged into one that was not read, it still counts itself.
    let mut merged = collected_key.receipt.inputs.clone();
    let mut source = merged.incidents[0].clone();
    source.id = "PINC1-MERGED".to_owned();
    source.acknowledgements.clear();
    source.log_acknowledged_at = None;
    source.merged_into = Some(merged.incidents[0].id.clone());
    merged.incidents.push(source);
    let assessed = super::rules::assess_all(&merged, &settings);
    assert_eq!(assessed.incident_timings.outcome, Outcome::Passed);
    assert_eq!(assessed.post_incident_reviews.outcome, Outcome::Passed);
    for result in [
        incident_timings_result(
            "northwind",
            &key_config.target_id(),
            &key_config.target_name(),
            &merged,
            &assessed.incident_timings,
            &collected_key.settings.incident_timings,
            collected_key.started_at,
        ),
        post_incident_reviews_result(
            "northwind",
            &key_config.target_id(),
            &key_config.target_name(),
            &merged,
            &assessed.post_incident_reviews,
            &collected_key.settings.post_incident_reviews,
            collected_key.started_at,
        ),
    ] {
        assert!(result.observations().iter().any(|fact| {
            fact.key == "incidents-merged" && fact.detail.starts_with("1 more incident was merged")
        }));
    }
    merged.incidents.last_mut().unwrap().merged_into = Some("PUNREAD".to_owned());
    let assessed = super::rules::assess_all(&merged, &settings);
    assert_eq!(assessed.incident_timings.outcome, Outcome::Failed);
    assert_eq!(assessed.post_incident_reviews.outcome, Outcome::Failed);

    // A priority PagerDuty does not have marks no incident as major, so nothing is judged. One it
    // has and nobody used is a real zero.
    let named = |names: &[&str]| {
        let mut settings = settings.clone();
        settings.post_incident_reviews = settings.post_incident_reviews.with_for(
            POST_INCIDENT_REVIEWS_PARAMETERS.parameters,
            MAJOR_INCIDENT_PRIORITIES.key,
            SettingValue::Names {
                names: names.iter().map(|&name| name.to_owned()).collect(),
            },
        );
        settings
    };
    fake.set(
        PRIORITIES_FIRST_PAGE,
        vec![Page::ok(
            json!({"priorities": [{"name": "SEV1"}], "more": false, "total": 1}),
        )],
    );
    for (name, outcome) in [
        ("SEV-1", Outcome::InsufficientEvidence),
        ("sev1", Outcome::Passed),
    ] {
        let run = observe(&key_config, &named(&[name]), deadline_in(10)).await;
        let reviews = &run.receipt.assessments.post_incident_reviews;
        assert_eq!((reviews.major_incidents, reviews.outcome), (0, outcome));
        assert_eq!(run.health.state, HealthState::Verified);
    }
    fake.set(
        PRIORITIES_FIRST_PAGE,
        vec![Page::pd_error(StatusCode::FORBIDDEN, 2010, "Access denied")],
    );
    let run = observe(&key_config, &named(&["sev1"]), deadline_in(10)).await;
    let reviews = &run.receipt.assessments.post_incident_reviews;
    assert_eq!(reviews.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        reviews.coverage_reasons,
        [CoverageReason::MissingPermission]
    );
    // Neither does a judged incident of another configured priority answer for such a name: a pass
    // is undecided, and a failure stands without a full list of what fails.
    let mut inputs = collected_key.receipt.inputs.clone();
    for incident in &mut inputs.incidents {
        incident.priority_name = Some("P1".to_owned());
    }
    let two = named(&["P1", "SEV-1"]);
    let mut unreadable = inputs.clone();
    unreadable.priorities_error = Some(super::SourceError::ScopeDenied);
    inputs.priority_names = Some(vec!["P1".to_owned()]);
    for (mut inputs, reason) in [
        (unreadable, CoverageReason::MissingPermission),
        (inputs, CoverageReason::NotStated),
    ] {
        for outcome in [Outcome::InsufficientEvidence, Outcome::Failed] {
            let reviews = super::rules::assess_all(&inputs, &two).post_incident_reviews;
            assert_eq!(reviews.outcome, outcome);
            assert_eq!(reviews.coverage_reasons, [reason]);
            let result = post_incident_reviews_result(
                "northwind",
                &key_config.target_id(),
                &key_config.target_name(),
                &inputs,
                &reviews,
                &two.post_incident_reviews,
                collected_key.started_at,
            );
            assert!(result.failing_resources().is_empty());
            assert!(
                result
                    .observations()
                    .iter()
                    .any(|fact| fact.detail.contains("sev-1"))
            );
            inputs.incident_reviews.clear();
            inputs.action_items.clear();
        }
    }

    let mut inputs = collected_key.receipt.inputs.clone();
    inputs.services[0].escalation_policy_id = None;
    inputs.services[1].escalation_policy_id = None;
    let coverage = |inputs: &super::rules::Inputs| {
        service_coverage_result(
            "northwind",
            &key_config.target_id(),
            &key_config.target_name(),
            inputs,
            &super::rules::assess_all(inputs, &settings).service_coverage,
            collected_key.started_at,
        )
    };
    // Disabling a service without anyone on call is no proof that it was fixed.
    let mut in_use = collected_key.receipt.inputs.clone();
    in_use.services[0].escalation_policy_id = None;
    let mut disabled = in_use.clone();
    disabled.services[0].status = "disabled".to_owned();
    let stopped = passes_once_stopped(&[coverage(&in_use)], &[coverage(&disabled)]);
    assert_eq!(stopped.len(), 1);
    inputs.incidents[0].log_acknowledged_at = None;
    inputs.incident_reviews.clear();
    inputs.action_items.clear();
    let failed = super::rules::assess_all(&inputs, &settings);
    let service = service_coverage_result(
        "northwind",
        &key_config.target_id(),
        &key_config.target_name(),
        &inputs,
        &failed.service_coverage,
        collected_key.started_at,
    );
    let timings = incident_timings_result(
        "northwind",
        &key_config.target_id(),
        &key_config.target_name(),
        &inputs,
        &failed.incident_timings,
        &collected_key.settings.incident_timings,
        collected_key.started_at,
    );
    let reviews = post_incident_reviews_result(
        "northwind",
        &key_config.target_id(),
        &key_config.target_name(),
        &inputs,
        &failed.post_incident_reviews,
        &collected_key.settings.post_incident_reviews,
        collected_key.started_at,
    );
    assert_eq!(
        service
            .failing_resources()
            .iter()
            .map(|resource| resource.id.as_str())
            .collect::<Vec<_>>(),
        ["service/PSVC1", "service/PSVC2"]
    );
    for check in [timings, reviews] {
        assert_eq!(check.failing_resources().len(), 1);
        assert_eq!(check.failing_resources()[0].id, "incident/PINC1");
    }

    // A listing that broke off keeps the failures that were read, and passes nothing.
    let gap = Some(super::rules::SourceError::PaginationGap);
    let outcomes = |inputs: &super::rules::Inputs| {
        let assessed = super::rules::assess_all(inputs, &settings);
        [
            assessed.service_coverage.outcome,
            assessed.incident_timings.outcome,
            assessed.post_incident_reviews.outcome,
        ]
    };
    inputs.services_error = gap;
    inputs.schedules_error = gap;
    inputs.incidents_error = gap;
    assert_eq!(outcomes(&inputs), [Outcome::Failed; 3]);
    let assessed = super::rules::assess_all(&inputs, &settings);
    let partial = service_coverage_result(
        "northwind",
        &key_config.target_id(),
        &key_config.target_name(),
        &inputs,
        &assessed.service_coverage,
        collected_key.started_at,
    );
    assert!(partial.failing_resources().is_empty());
    let replayed = portable::export("northwind", &partial)
        .unwrap()
        .replay_judged(
            [super::rules::SERVICE_ONCALL_COVERAGE],
            &super::rules::JUDGES,
        )
        .unwrap();
    assert_eq!(replayed.outcome, partial.outcome());
    let mut undecided = collected_key.receipt.inputs.clone();
    undecided.services_error = gap;
    undecided.incidents_error = gap;
    assert_eq!(outcomes(&undecided), [Outcome::InsufficientEvidence; 3]);
    // An incident merged into one that was read never counts itself, also when that one was
    // merged into an unread incident or its own review was not read.
    for unread_review in [false, true] {
        let mut chain = undecided.clone();
        let mut source = chain.incidents[0].clone();
        source.id = "PINC1-MERGED".to_owned();
        source.acknowledgements.clear();
        source.log_acknowledged_at = None;
        source.merged_into = Some(chain.incidents[0].id.clone());
        if unread_review {
            chain.reviews_error = gap;
            chain.incident_reviews[0].incident_id = source.id.clone();
            chain.incident_reviews[0].status = "started".to_owned();
        } else {
            chain.incidents[0].merged_into = Some("PUNREAD".to_owned());
        }
        chain.incidents.push(source);
        assert_eq!(outcomes(&chain), [Outcome::InsufficientEvidence; 3]);
    }
    // Unread log entries of one incident leave the failure of another one standing.
    let mut logs = collected_key.receipt.inputs.clone();
    let mut unread = logs.incidents[0].clone();
    unread.id = "PINC1-UNREAD".to_owned();
    unread.acknowledgements.clear();
    unread.log_acknowledged_at = None;
    logs.incidents.push(unread);
    logs.incident_logs_error = Some(super::rules::SourceError::Unavailable);
    assert_eq!(outcomes(&logs)[1], Outcome::InsufficientEvidence);
    logs.incident_logs_unread.insert("PINC1-UNREAD".to_owned());
    assert_eq!(outcomes(&logs)[1], Outcome::InsufficientEvidence);
    logs.incidents[0].acknowledgements.clear();
    logs.incidents[0].log_acknowledged_at = None;
    assert_eq!(outcomes(&logs)[1], Outcome::Failed);
    // What an unread policy, responder, incident or review may settle is no failure.
    undecided.escalation_policies.clear();
    undecided.escalation_policies_error = gap;
    undecided.incidents[0].log_acknowledged_at = None;
    undecided.incidents[0].merged_into = Some("PUNREAD".to_owned());
    undecided.incident_reviews.clear();
    undecided.reviews_error = gap;
    assert_eq!(outcomes(&undecided), [Outcome::InsufficientEvidence; 3]);
    undecided.escalation_policies = collected_key.receipt.inputs.escalation_policies.clone();
    undecided.oncalls.clear();
    undecided.oncalls_error = gap;
    assert_eq!(outcomes(&undecided), [Outcome::InsufficientEvidence; 3]);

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

    // A service deleted while the pages are read lowers the total and moves another one, never
    // read, onto the first page.
    let service = service_json("PSVC1", "Checkout API", "active", Some("PEPOL1"));
    fake.set(
        SERVICES_FIRST_PAGE,
        vec![Page::ok(classic_page(
            "services",
            vec![service],
            true,
            Some(2),
        ))],
    );
    fake.set(
        &SERVICES_FIRST_PAGE.replace("offset=0", "offset=1"),
        vec![Page::ok(classic_page("services", vec![], false, Some(1)))],
    );
    let shrunk = observe(&key_config, &settings, deadline_in(10)).await;
    assert_eq!(
        shrunk.receipt.inputs.services_error,
        Some(super::rules::SourceError::PaginationGap)
    );
    assert_eq!(
        shrunk.receipt.assessments.service_coverage.outcome,
        Outcome::InsufficientEvidence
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
