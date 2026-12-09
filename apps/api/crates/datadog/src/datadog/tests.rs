//! Unit tests for the Datadog connector: official site SSRF validation, key redaction,
//! error classification, pagination and body caps, rate-limit backoff, pure rule evaluation,
//! Flex Logs total-retention semantics, portable export trimming, and offline replay.

use std::{
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use chrono::{DateTime, Utc};
use open_compliance_google_workspace::portable::digest;
use reqwest::StatusCode;
use serde_json::{Value, json};
use tokio::time::Instant;
use tracing_subscriber::fmt::MakeWriter;

use super::{
    Config, Failure,
    client::{ApiKey, AppKey, Datadog, OFFICIAL_SITES, parse_site, retry_after, site_label},
    observe,
    rules::{
        ArchiveState, IndexStanding, Inputs, JUDGE, JudgedInputs, LogArchive, LogIndex,
        MIN_LOG_RETENTION_DAYS, Monitor, Outcome, PERM_LOGS_READ_ARCHIVES, PERM_LOGS_READ_CONFIG,
        PERM_MONITORS_READ, PERM_SECURITY_RULES_READ, Parameters, RULE, RULE_VERSION, Receipt,
        SecurityRule, SourceError, assess, result,
    },
    run_complete,
    test_support::{
        API_KEY, APP_KEY, ARCHIVES_PATH, FakeDatadog, INDEXES_PATH, MONITORS_FIRST_PAGE, Page,
        SECURITY_RULES_FIRST_PAGE, key_files, key_files_with, log_archive, log_index, monitor,
        security_rule, security_rules_page, settings_with, unset_settings,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CoverageReason, CoverageState, Outcome as ContractOutcome, health::HealthState, portable,
    },
    test_settings::{Settings, Value as SettingValue},
};

const WORKSPACE: &str = "northwind";

fn policy(public_demo: bool) -> AccessPolicy {
    AccessPolicy::new("http://127.0.0.1:3000", public_demo, public_demo).unwrap()
}

fn lookup<'a>(entries: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |key| {
        entries
            .iter()
            .find(|(name, _)| *name == key)
            .map(|(_, value)| (*value).to_owned())
    }
}

fn portable_bundle(check_result: &crate::connector_contract::CheckResult) -> portable::Bundle {
    let bundle = portable::export(WORKSPACE, check_result).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let expected = digest(&bytes);
    let verified = portable::verify_judged(bytes.as_slice(), &expected, [RULE], &[JUDGE]).unwrap();
    assert_eq!(verified.outcome, check_result.outcome());
    bundle
}

#[test]
fn official_site_validation_accepts_all_nine_sites_and_rejects_untrusted_hosts() {
    assert_eq!(OFFICIAL_SITES.len(), 9);
    for (site, expected_label, expected_origin) in OFFICIAL_SITES {
        let (canonical, label, url) = parse_site(&format!("  {}  ", site.to_ascii_uppercase()))
            .unwrap_or_else(|| panic!("site {site} must be accepted"));
        assert_eq!(canonical, site);
        assert_eq!(label, expected_label);
        assert_eq!(url.origin().ascii_serialization(), expected_origin);
        assert_eq!(site_label(site), Some(expected_label));
    }

    for rejected in [
        "",
        "   ",
        "https://api.datadoghq.com",
        "http://datadoghq.com",
        "api.datadoghq.com",
        "datadoghq.com/api",
        "datadoghq.com:443",
        "user@datadoghq.com",
        "datadoghq.com?foo=bar",
        "datadoghq.com.evil.example",
        "127.0.0.1",
        "localhost",
    ] {
        assert!(parse_site(rejected).is_none(), "must reject {rejected:?}");
    }
}

#[test]
fn config_from_settings_validates_policy_oidc_workspace_site_and_redacts_debug() {
    let (_dir, api_file, app_file) = key_files();
    let entries = [
        ("OPEN_COMPLIANCE_DATADOG_WORKSPACE", WORKSPACE),
        ("OPEN_COMPLIANCE_DATADOG_SITE", "datadoghq.eu"),
        (
            "OPEN_COMPLIANCE_DATADOG_API_KEY_FILE",
            api_file.to_str().unwrap(),
        ),
        (
            "OPEN_COMPLIANCE_DATADOG_APP_KEY_FILE",
            app_file.to_str().unwrap(),
        ),
    ];

    assert!(
        Config::from_settings(&policy(false), true, lookup(&[]))
            .unwrap()
            .is_none()
    );
    assert!(Config::from_settings(&policy(true), true, lookup(&entries)).is_err());
    assert!(Config::from_settings(&policy(false), false, lookup(&entries)).is_err());

    let mut demo_ws = entries;
    demo_ws[0].1 = "demo";
    assert!(Config::from_settings(&policy(false), true, lookup(&demo_ws)).is_err());

    let mut bad_site = entries;
    bad_site[1].1 = "https://evil.example";
    assert!(Config::from_settings(&policy(false), true, lookup(&bad_site)).is_err());

    let config = Config::from_settings(&policy(false), true, lookup(&entries))
        .unwrap()
        .unwrap();
    assert_eq!(config.workspace(), WORKSPACE);
    assert_eq!(config.site(), "datadoghq.eu");
    assert_eq!(config.site_label(), "EU1");

    let debug = format!("{config:?}");
    assert!(debug.contains("datadoghq.eu"), "{debug}");
    assert!(!debug.contains(api_file.to_str().unwrap()), "{debug}");
    assert!(!debug.contains(app_file.to_str().unwrap()), "{debug}");
    assert!(!debug.contains(API_KEY), "{debug}");
    assert!(!debug.contains(APP_KEY), "{debug}");
}

#[test]
fn api_and_app_key_wrappers_reject_invalid_values_and_redact_debug() {
    assert!(ApiKey::new("").is_none());
    assert!(ApiKey::new("   \n\t ").is_none());
    assert!(ApiKey::new("bad\nkey").is_none());
    assert!(ApiKey::new("bad key").is_none());
    assert!(AppKey::new("").is_none());
    assert!(AppKey::new("bad\0key").is_none());

    let api = ApiKey::new(&format!(" {API_KEY}\n")).unwrap();
    let app = AppKey::new(&format!(" {APP_KEY}\r\n")).unwrap();
    assert_eq!(format!("{api:?}"), "ApiKey(..)");
    assert_eq!(format!("{app:?}"), "AppKey(..)");
    assert!(!format!("{api:?}").contains(API_KEY));
    assert!(!format!("{app:?}").contains(APP_KEY));
}

#[tokio::test]
async fn fixture_1_passing_run_and_offline_replay_with_zero_secret_leakage() {
    let server = FakeDatadog::start().await;
    server.serve_passing();
    let (_dir, api_file, app_file) = key_files();
    let config = Config::fixture(WORKSPACE, server.origin.clone(), api_file, app_file);
    let settings = settings_with(Some(90));

    let collected = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.health.reason, None);
    assert!(!server.validate_saw_app_key());

    let assessment = &collected.receipt.assessment;
    assert_eq!(assessment.outcome, Outcome::Passed);
    assert_eq!(assessment.coverage, CoverageState::Complete);
    assert!(assessment.coverage_reasons.is_empty());
    assert_eq!(assessment.required_retention_days, Some(90));
    assert_eq!(assessment.indexes_total, 2);
    assert_eq!(assessment.indexes_meeting_retention, 2);
    assert_eq!(assessment.indexes_short_retention, 0);
    assert_eq!(assessment.indexes_without_retention, 0);
    assert_eq!(assessment.working_archives, 1);
    assert_eq!(assessment.failing_archives, 0);
    assert_eq!(assessment.unknown_archives, 0);
    assert_eq!(assessment.enabled_security_rules, 1);
    assert_eq!(assessment.active_log_monitors, 1);
    assert_eq!(assessment.active_monitors_total, 2);
    assert_eq!(assessment.enabled_detection_rules_total, 2);
    assert_eq!(assessment.severity_counts.high, 2);
    assert!(assessment.sources_without_retention.is_empty());
    assert!(assessment.sources_without_archive.is_empty());
    assert!(assessment.missing_permissions.is_empty());

    // Offline replay via Receipt::replay, Receipt::replay_recorded, and portable JUDGE.
    assert_eq!(collected.receipt.replay(&settings), *assessment);
    assert_eq!(collected.receipt.replay_recorded(), Some(Outcome::Passed));
    assert_eq!(
        collected.receipt.replay(&settings_with(Some(120))).outcome,
        Outcome::Failed
    );

    let check = result(
        WORKSPACE,
        config.site(),
        &config.target_name(),
        &collected.receipt.inputs,
        assessment,
        &settings,
        collected.started_at,
    );
    assert!(run_complete(&collected, &check));
    assert!(portable::fits(WORKSPACE, &check));

    let mut bundle = portable_bundle(&check);
    let verified = bundle.replay_judged([RULE], &[JUDGE]).unwrap();
    assert_eq!(verified.outcome, ContractOutcome::Passed);

    // Tampering with the exported outcome must be rejected by offline replay.
    bundle.record["outcome"] = json!("failed");
    assert!(bundle.replay_judged([RULE], &[JUDGE]).is_err());

    // Zero secret or archive integration credential leakage in receipt or portable check JSON.
    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let check_json = serde_json::to_string(&check).unwrap();
    for secret in [API_KEY, APP_KEY, "SYNTHETIC_DROP_ME_ACCESS_KEY"] {
        assert!(!receipt_json.contains(secret), "receipt leaked {secret}");
        assert!(!check_json.contains(secret), "check leaked {secret}");
    }
}

#[tokio::test]
async fn fixture_2_short_retention_fails_and_fixture_2b_flex_logs_total_semantics_passes() {
    let server = FakeDatadog::start().await;
    server.serve_short_retention();
    let (_dir, api_file, app_file) = key_files();
    let config = Config::fixture(WORKSPACE, server.origin.clone(), api_file, app_file);
    let settings_90 = settings_with(Some(90));

    let short = observe(
        &config,
        &settings_90,
        Instant::now() + Duration::from_secs(10),
    )
    .await;
    assert_eq!(short.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(short.receipt.assessment.indexes_short_retention, 1);
    assert_eq!(
        short.receipt.assessment.indexes[0].standing,
        IndexStanding::ShortRetention
    );
    assert_eq!(
        short.receipt.replay(&settings_with(Some(15))).outcome,
        Outcome::Passed
    );

    // Flex Logs total retention (Standard 15d, Flex 360d -> effective 360d, NOT 375d).
    server.serve_flex_logs_retention();
    let flex = observe(
        &config,
        &settings_90,
        Instant::now() + Duration::from_secs(10),
    )
    .await;
    assert_eq!(flex.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(
        flex.receipt.assessment.indexes[0].effective_retention_days,
        Some(360)
    );
    assert_eq!(
        flex.receipt.replay(&settings_with(Some(360))).outcome,
        Outcome::Passed
    );
    assert_eq!(
        flex.receipt.replay(&settings_with(Some(361))).outcome,
        Outcome::Failed
    );
}

#[tokio::test]
async fn fixture_3_no_archive_and_failing_archive_fail_while_unknown_stays_insufficient() {
    let server = FakeDatadog::start().await;
    let (_dir, api_file, app_file) = key_files();
    let config = Config::fixture(WORKSPACE, server.origin.clone(), api_file, app_file);
    let settings = settings_with(Some(90));

    server.serve_no_archives();
    let none = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(none.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(none.receipt.assessment.working_archives, 0);
    assert_eq!(
        none.receipt.assessment.sources_without_archive,
        vec!["main", "security"]
    );

    server.serve_failing_archives();
    let failing = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(failing.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(failing.receipt.assessment.failing_archives, 1);

    // UNKNOWN archive state with no WORKING archive stays InsufficientEvidence (never Passed).
    server.serve_passing();
    server.set(
        ARCHIVES_PATH,
        vec![Page::ok(json!({
            "data": [log_archive("arch-unk", "Unknown Archive", "*", "UNKNOWN")]
        }))],
    );
    let unknown = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(
        unknown.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(unknown.receipt.assessment.unknown_archives, 1);
    assert!(
        unknown
            .receipt
            .assessment
            .coverage_reasons
            .contains(&CoverageReason::SourceUnavailable)
    );

    // WORKING_AUTH_LEGACY satisfies the working archive requirement.
    server.set(
        ARCHIVES_PATH,
        vec![Page::ok(json!({
            "data": [log_archive("arch-leg", "Legacy Auth Archive", "service:api", "WORKING_AUTH_LEGACY")]
        }))],
    );
    let legacy = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(legacy.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(legacy.receipt.assessment.working_archives, 1);
    assert_eq!(
        legacy.receipt.assessment.archives[0].state,
        ArchiveState::WorkingAuthLegacy
    );
}

#[tokio::test]
async fn fixture_4_zero_detection_rules_fails_and_monitor_mute_uses_observed_timestamp() {
    let server = FakeDatadog::start().await;
    server.serve_zero_detection_rules();
    let (_dir, api_file, app_file) = key_files();
    let config = Config::fixture(WORKSPACE, server.origin.clone(), api_file, app_file);
    let settings = settings_with(Some(90));

    let zero = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(zero.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(zero.receipt.assessment.enabled_detection_rules_total, 0);

    // Pure replay check for timed mute evaluated strictly against observed_at / finished_at.
    let t_observed = DateTime::parse_from_rfc3339("2026-12-09T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let make_inputs = |muted_all_until: Option<i64>, muted_all_indefinitely: bool| Inputs {
        observed_at: t_observed,
        indexes: vec![LogIndex {
            name: "main".to_owned(),
            filter_query: Some("*".to_owned()),
            standard_retention_days: Some(90),
            flex_retention_days: None,
            is_rate_limited: false,
        }],
        indexes_error: None,
        archives: vec![LogArchive {
            id: "a1".to_owned(),
            name: "Archive".to_owned(),
            destination_type: "s3".to_owned(),
            destination_target: "s3://corp-logs".to_owned(),
            query: "*".to_owned(),
            state: ArchiveState::Working,
        }],
        archives_error: None,
        security_rules: Vec::new(),
        security_rules_error: None,
        monitors: vec![Monitor {
            id: 500,
            name: "Log alert".to_owned(),
            monitor_type: "log alert".to_owned(),
            overall_state: Some("OK".to_owned()),
            priority: Some(2),
            is_deleted: false,
            is_draft: false,
            muted_all_indefinitely,
            muted_all_until,
        }],
        monitors_error: None,
        missing_permissions: Vec::new(),
    };

    // Muted until after observed_at -> inactive -> Failed.
    let muted_future = make_inputs(Some(t_observed.timestamp() + 3600), false);
    let assessed_muted = assess(&muted_future, &settings);
    assert_eq!(assessed_muted.outcome, Outcome::Failed);
    let check_muted = result(
        WORKSPACE,
        "datadoghq.com",
        "Datadog US1 (datadoghq.com)",
        &muted_future,
        &assessed_muted,
        &settings,
        t_observed,
    );
    assert_eq!(
        portable_bundle(&check_muted)
            .replay_judged([RULE], &[JUDGE])
            .unwrap()
            .outcome,
        ContractOutcome::Failed
    );

    // Muted until before observed_at -> expired mute -> active -> Passed.
    let muted_expired = make_inputs(Some(t_observed.timestamp() - 60), false);
    let assessed_active = assess(&muted_expired, &settings);
    assert_eq!(assessed_active.outcome, Outcome::Passed);
    let check_active = result(
        WORKSPACE,
        "datadoghq.com",
        "Datadog US1 (datadoghq.com)",
        &muted_expired,
        &assessed_active,
        &settings,
        t_observed,
    );
    assert_eq!(
        portable_bundle(&check_active)
            .replay_judged([RULE], &[JUDGE])
            .unwrap()
            .outcome,
        ContractOutcome::Passed
    );

    // Muted indefinitely -> inactive -> Failed.
    let muted_forever = make_inputs(None, true);
    assert_eq!(assess(&muted_forever, &settings).outcome, Outcome::Failed);
}

#[tokio::test]
async fn fixture_5_error_classification_and_ambiguous_forbidden_resolution() {
    let server = FakeDatadog::start().await;
    let (_dir, api_file, app_file) = key_files();
    let config = Config::fixture(WORKSPACE, server.origin.clone(), api_file, app_file);
    let settings = settings_with(Some(90));

    // (a) Explicit 403 missing permission on indexes -> MissingPermission naming logs_read_config.
    server.serve_passing();
    server.set(
        INDEXES_PATH,
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({ "errors": ["Missing permission: logs_read_config"] }),
        )],
    );
    let missing_perm = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(missing_perm.failure, None);
    assert_eq!(
        missing_perm.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        missing_perm.receipt.assessment.missing_permissions,
        vec![PERM_LOGS_READ_CONFIG]
    );
    assert_eq!(missing_perm.health.state, HealthState::Degraded);
    assert_eq!(
        missing_perm.health.reason,
        Some(CoverageReason::MissingPermission)
    );

    // (b) Bare 403 on archives while other endpoints return 200 -> resolves to PermissionDenied.
    server.serve_passing();
    server.set(
        ARCHIVES_PATH,
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({ "errors": ["Forbidden"] }),
        )],
    );
    let bare_one = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(bare_one.failure, None);
    assert_eq!(
        bare_one.receipt.assessment.missing_permissions,
        vec![PERM_LOGS_READ_ARCHIVES]
    );
    assert_eq!(
        bare_one.health.reason,
        Some(CoverageReason::MissingPermission)
    );

    // (c) Bare 403 on ALL four endpoints (valid API key, revoked App key) -> resolves to
    // Authentication / CredentialsRefused / Revoked, NEVER MissingPermission!
    let bare_403 = Page::json_status(StatusCode::FORBIDDEN, json!({ "errors": ["Forbidden"] }));
    server.set(INDEXES_PATH, vec![bare_403.clone()]);
    server.set(ARCHIVES_PATH, vec![bare_403.clone()]);
    server.set(SECURITY_RULES_FIRST_PAGE, vec![bare_403.clone()]);
    server.set(MONITORS_FIRST_PAGE, vec![bare_403]);
    let all_bare = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(all_bare.failure, Some(Failure::CredentialsRefused));
    assert_eq!(all_bare.health.state, HealthState::Revoked);
    assert_eq!(all_bare.health.reason, None);
    assert!(all_bare.receipt.assessment.missing_permissions.is_empty());
    assert!(
        !all_bare
            .receipt
            .assessment
            .coverage_reasons
            .contains(&CoverageReason::MissingPermission)
    );

    // (c2) Explicit 403 missing permissions on security rules and monitors name both permissions.
    server.serve_passing();
    server.set(
        SECURITY_RULES_FIRST_PAGE,
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({ "errors": ["Missing permission: security_monitoring_rules_read"] }),
        )],
    );
    server.set(
        MONITORS_FIRST_PAGE,
        vec![Page::json_status(
            StatusCode::FORBIDDEN,
            json!({ "errors": ["Missing permission: monitors_read"] }),
        )],
    );
    let missing_both = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(
        missing_both.receipt.assessment.missing_permissions,
        vec![PERM_MONITORS_READ, PERM_SECURITY_RULES_READ]
    );

    // (d) 404 on Cloud SIEM security monitoring rules -> OutOfLicence, InsufficientEvidence.
    server.serve_cloud_siem_unlicensed();
    let unlicensed = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(
        unlicensed.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        unlicensed.receipt.assessment.coverage_reasons,
        vec![CoverageReason::OutOfLicence]
    );
    assert!(unlicensed.receipt.assessment.missing_permissions.is_empty());

    // (e) HTTP 500 & malformed JSON / missing array / negative retention -> InsufficientEvidence.
    server.serve_passing();
    server.set(
        INDEXES_PATH,
        vec![Page::json_status(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "errors": ["internal error"] }),
        )],
    );
    let server_err = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(
        server_err.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        server_err.receipt.inputs.indexes_error,
        Some(SourceError::Unavailable)
    );

    for bad_body in [
        Page::raw(StatusCode::OK, "not-json"),
        Page::ok(json!({})),
        Page::ok(json!({ "indexes": [log_index("", Some(90), None, "*")] })),
        Page::ok(json!({ "indexes": [log_index("main", Some(-5), None, "*")] })),
    ] {
        server.serve_passing();
        server.set(INDEXES_PATH, vec![bad_body]);
        let invalid = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
        assert_eq!(
            invalid.receipt.inputs.indexes_error,
            Some(SourceError::InvalidResponse)
        );
        assert_eq!(
            invalid.receipt.assessment.outcome,
            Outcome::InsufficientEvidence
        );
    }

    // (f) 401 on validate -> CredentialsRefused / Revoked, never MissingPermission.
    server.refuse_api_key();
    let refused = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(refused.failure, Some(Failure::CredentialsRefused));
    assert_eq!(refused.health.state, HealthState::Revoked);
    assert_eq!(refused.health.reason, None);
    assert!(refused.receipt.assessment.missing_permissions.is_empty());
}

#[tokio::test]
async fn unset_retention_parameter_records_setting_not_set_unless_definitive_failure_occurs() {
    let server = FakeDatadog::start().await;
    server.serve_passing();
    let (_dir, api_file, app_file) = key_files();
    let config = Config::fixture(WORKSPACE, server.origin.clone(), api_file, app_file);
    let unset = unset_settings();

    // Unset setting with otherwise passing org -> InsufficientEvidence + SettingNotSet + Verified.
    let undecided = observe(&config, &unset, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(undecided.health.state, HealthState::Verified);
    assert_eq!(
        undecided.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        undecided.receipt.assessment.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );
    assert_eq!(
        undecided.receipt.assessment.missing_parameters,
        vec!["minLogRetentionDays"]
    );
    let check = result(
        WORKSPACE,
        config.site(),
        &config.target_name(),
        &undecided.receipt.inputs,
        &undecided.receipt.assessment,
        &unset,
        undecided.started_at,
    );
    assert!(run_complete(&undecided, &check));
    assert_eq!(check.blocking_settings(), &[MIN_LOG_RETENTION_DAYS.key]);
    assert_eq!(
        portable_bundle(&check)
            .replay_judged([RULE], &[JUDGE])
            .unwrap()
            .outcome,
        ContractOutcome::InsufficientEvidence
    );

    // Unset setting with NO archives -> definitive Failed clears SettingNotSet & blockingSettings.
    server.serve_no_archives();
    let failed = observe(&config, &unset, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(failed.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(failed.receipt.assessment.coverage, CoverageState::Complete);
    assert!(failed.receipt.assessment.coverage_reasons.is_empty());
    assert!(failed.receipt.assessment.missing_parameters.is_empty());
    let failed_check = result(
        WORKSPACE,
        config.site(),
        &config.target_name(),
        &failed.receipt.inputs,
        &failed.receipt.assessment,
        &unset,
        failed.started_at,
    );
    assert!(failed_check.blocking_settings().is_empty());
    assert_eq!(
        portable_bundle(&failed_check)
            .replay_judged([RULE], &[JUDGE])
            .unwrap()
            .outcome,
        ContractOutcome::Failed
    );
}

#[tokio::test]
async fn pagination_rate_limits_body_cap_and_error_precedence() {
    let server = FakeDatadog::start().await;
    server.serve_passing();

    // Multi-page security rules: page 0 has 100 rules, page 1 has 2 rules, total_count = 102.
    let page0_rules: Vec<Value> = (0..100)
        .map(|idx| {
            security_rule(
                &format!("rule-{idx:03}"),
                &format!("Rule {idx}"),
                true,
                false,
                "log_detection",
                "medium",
            )
        })
        .collect();
    let page1_rules = vec![
        security_rule(
            "rule-100",
            "Rule 100",
            true,
            false,
            "log_detection",
            "critical",
        ),
        security_rule("rule-101", "Rule 101", true, false, "log_detection", "low"),
    ];
    let sec_page_1 = "/api/v2/security_monitoring/rules?page%5Bsize%5D=100&page%5Bnumber%5D=1";
    server.set(
        SECURITY_RULES_FIRST_PAGE,
        vec![Page::ok(security_rules_page(
            page0_rules.clone(),
            Some(102),
            Some(102),
        ))],
    );
    server.set(
        sec_page_1,
        vec![Page::ok(security_rules_page(
            page1_rules,
            Some(102),
            Some(102),
        ))],
    );

    // Multi-page monitors: page 0 has 100 monitors, page 1 has 1 log monitor.
    let page0_monitors: Vec<Value> = (1..=100)
        .map(|id| {
            monitor(
                id,
                &format!("Metric {id}"),
                "metric alert",
                Some(4),
                json!({}),
            )
        })
        .collect();
    let page1_monitors = vec![monitor(
        101,
        "Audit log alert",
        "audit alert",
        Some(1),
        json!({}),
    )];
    let mon_page_1 = "/api/v1/monitor?page=1&page_size=100";
    server.set(MONITORS_FIRST_PAGE, vec![Page::ok(json!(page0_monitors))]);
    server.set(mon_page_1, vec![Page::ok(json!(page1_monitors))]);

    let (_dir, api_file, app_file) = key_files();
    let config = Config::fixture_with_backoff(
        WORKSPACE,
        server.origin.clone(),
        api_file.clone(),
        app_file.clone(),
        Duration::from_millis(5),
    );
    let settings = settings_with(Some(90));
    let collected = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.assessment.enabled_security_rules, 102);
    assert_eq!(collected.receipt.assessment.active_log_monitors, 1);
    assert_eq!(collected.receipt.assessment.active_monitors_total, 101);

    // Duplicate rule ID on page 1 -> PaginationGap.
    server.set(
        sec_page_1,
        vec![Page::ok(security_rules_page(
            vec![security_rule(
                "rule-000",
                "Duplicate",
                true,
                false,
                "log_detection",
                "high",
            )],
            Some(102),
            Some(102),
        ))],
    );
    let dup = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(
        dup.receipt.inputs.security_rules_error,
        Some(SourceError::PaginationGap)
    );

    // Page > 0 error precedence: 429 on page 1 stays RateLimited; 500 on page 1 becomes PaginationGap.
    server.set(
        sec_page_1,
        vec![Page::json_status(
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "errors": ["Rate limit exceeded"] }),
        )],
    );
    let rate_limited = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(
        rate_limited.receipt.inputs.security_rules_error,
        Some(SourceError::RateLimited)
    );
    server.set(
        sec_page_1,
        vec![Page::json_status(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "errors": ["boom"] }),
        )],
    );
    let page1_500 = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(
        page1_500.receipt.inputs.security_rules_error,
        Some(SourceError::PaginationGap)
    );

    // 429 retry recovers cleanly on 2nd attempt (including validate_api_key).
    server.serve_passing();
    server.set_validate_pages(vec![
        Page::json_status(
            StatusCode::TOO_MANY_REQUESTS,
            json!({ "errors": ["limit"] }),
        )
        .header("Retry-After", "0"),
        Page::ok(json!({ "valid": true })),
    ]);
    let recovered = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(recovered.failure, None);
    assert_eq!(recovered.receipt.assessment.outcome, Outcome::Passed);

    // Bounded body cap and bounded MAX_PAGES cap enforced directly on client.
    let api_key = ApiKey::new(API_KEY).unwrap();
    let app_key = AppKey::new(APP_KEY).unwrap();
    let capped_client = Datadog::new(server.origin.clone())
        .unwrap()
        .with_max_body_bytes(32);
    let oversized = capped_client
        .list_indexes(&api_key, &app_key, Instant::now() + Duration::from_secs(5))
        .await;
    assert_eq!(oversized.error, Some(SourceError::InvalidResponse));

    let page_capped = Datadog::new(server.origin.clone())
        .unwrap()
        .with_max_pages(1);
    server.set(
        SECURITY_RULES_FIRST_PAGE,
        vec![Page::ok(security_rules_page(
            page0_rules,
            Some(200),
            Some(200),
        ))],
    );
    let capped_rules = page_capped
        .list_security_rules(&api_key, &app_key, Instant::now() + Duration::from_secs(5))
        .await;
    assert_eq!(capped_rules.error, Some(SourceError::PaginationGap));

    // Retry-After parser handles delay-seconds and HTTP-date.
    let now = DateTime::parse_from_rfc3339("2026-12-09T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    assert_eq!(retry_after("45", now), Some(Duration::from_secs(45)));
    assert_eq!(
        retry_after("Wed, 09 Dec 2026 12:01:00 GMT", now),
        Some(Duration::from_secs(60))
    );
}

#[tokio::test]
async fn large_org_portable_export_trims_cleanly_within_64kib_and_verifies_offline() {
    let observed_at = DateTime::parse_from_rfc3339("2026-12-09T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let indexes: Vec<LogIndex> = (0..120)
        .map(|i| LogIndex {
            name: format!("prod-index-{i:03}"),
            filter_query: Some(format!("env:prod service:worker-{i:03}")),
            standard_retention_days: Some(if i == 0 { 7 } else { 90 }),
            flex_retention_days: None,
            is_rate_limited: false,
        })
        .collect();
    let security_rules: Vec<SecurityRule> = (0..220)
        .map(|i| SecurityRule {
            id: format!("siem-rule-{i:04}"),
            name: format!(
                "Security detection rule #{i:04} with detailed audit description for large org test"
            ),
            is_enabled: true,
            is_deleted: false,
            is_default: true,
            rule_type: "log_detection".to_owned(),
            severities: vec!["high".to_owned(), "medium".to_owned()],
        })
        .collect();
    let inputs = Inputs {
        observed_at,
        indexes,
        indexes_error: None,
        archives: vec![LogArchive {
            id: "arch-main".to_owned(),
            name: "Primary S3 Archive".to_owned(),
            destination_type: "s3".to_owned(),
            destination_target: "s3://corp-logs/datadog".to_owned(),
            query: "*".to_owned(),
            state: ArchiveState::Working,
        }],
        archives_error: None,
        security_rules,
        security_rules_error: None,
        monitors: Vec::new(),
        monitors_error: None,
        missing_permissions: Vec::new(),
    };
    let settings = settings_with(Some(90));
    let receipt = Receipt::new(inputs, &settings);
    assert_eq!(receipt.assessment.outcome, Outcome::Failed);
    let check = result(
        WORKSPACE,
        "datadoghq.com",
        "Datadog US1 (datadoghq.com)",
        &receipt.inputs,
        &receipt.assessment,
        &settings,
        observed_at,
    );
    assert!(portable::fits(WORKSPACE, &check));
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.key == "records-not-listed")
    );
    // Failing index (`prod-index-000`, 7 days) is preserved at the front of the trimmed listing.
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.key == "index-prod-index-000")
    );
    assert_eq!(
        portable_bundle(&check)
            .replay_judged([RULE], &[JUDGE])
            .unwrap()
            .outcome,
        ContractOutcome::Failed
    );
}

#[test]
fn judge_rejects_tampered_settings_or_inconsistent_judged_inputs() {
    let observed_at = DateTime::parse_from_rfc3339("2026-12-09T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let consistent = JudgedInputs {
        indexes_readable: true,
        indexes_total: 1,
        indexes_without_retention: 0,
        min_positive_effective_retention_days: Some(90),
        archives_readable: true,
        working_archives: 1,
        failing_archives: 0,
        unknown_archives: 0,
        security_rules_readable: true,
        monitors_readable: true,
        enabled_security_rules: 1,
        unmuted_log_monitors: 0,
        timed_muted_log_monitors: 0,
        earliest_log_monitor_unmute_at: None,
        count_overflow: false,
    };
    assert!(consistent.consistent());
    assert_eq!(
        consistent.outcome(
            &Parameters {
                min_log_retention_days: Some(90),
            },
            observed_at,
        ),
        Some(ContractOutcome::Passed)
    );

    // Invalid inconsistent structs must be rejected.
    let mut bad_unreadable = consistent.clone();
    bad_unreadable.indexes_readable = false;
    assert!(!bad_unreadable.consistent());

    let mut bad_zero_min = consistent.clone();
    bad_zero_min.min_positive_effective_retention_days = Some(0);
    assert!(!bad_zero_min.consistent());

    let mut bad_overflow = consistent.clone();
    bad_overflow.count_overflow = true;
    assert!(!bad_overflow.consistent());

    // JUDGE rejects invalid setting value (`days = 0`, outside `valid_positive_days`).
    let bad_settings = Settings::defaults(super::PARAMETERS.parameters)
        .with(MIN_LOG_RETENTION_DAYS.key, SettingValue::Days { days: 0 });
    let judged = portable::Judged {
        settings: bad_settings,
        judged: &serde_json::to_value(&consistent).unwrap(),
        finished_at: observed_at,
    };
    assert_eq!((JUDGE.judge)(&judged), None);

    // Receipt with unknown rule_version returns None on replay_recorded.
    let mut receipt = Receipt::new(
        Inputs {
            observed_at,
            indexes: Vec::new(),
            indexes_error: None,
            archives: Vec::new(),
            archives_error: None,
            security_rules: Vec::new(),
            security_rules_error: None,
            monitors: Vec::new(),
            monitors_error: None,
            missing_permissions: Vec::new(),
        },
        &settings_with(Some(90)),
    );
    assert_eq!(receipt.rule_version, RULE_VERSION);
    assert_eq!(receipt.replay_recorded(), Some(Outcome::Failed));
    receipt.rule_version = "datadog-log-retention-archives-and-detection-rules@999".to_owned();
    assert_eq!(receipt.replay_recorded(), None);
}

#[derive(Clone, Default)]
struct LogBuffer(Arc<Mutex<Vec<u8>>>);

impl io::Write for LogBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogBuffer {
    type Writer = Self;

    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

#[tokio::test]
async fn unreadable_empty_or_symlink_secret_files_fail_closed_and_never_log_secrets() {
    let server = FakeDatadog::start().await;
    server.serve_passing();

    let (_dir, empty_api, valid_app) = key_files_with("   \n", APP_KEY);
    let config = Config::fixture(WORKSPACE, server.origin.clone(), empty_api, valid_app);
    let settings = settings_with(Some(90));

    let buffer = LogBuffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    let failed = observe(&config, &settings, Instant::now() + Duration::from_secs(5)).await;
    assert_eq!(failed.failure, Some(Failure::SecretUnreadable));
    assert_eq!(failed.health.state, HealthState::Revoked);
    assert_eq!(failed.health.reason, None);
    assert_eq!(server.validate_hits(), 0);

    // Symlink secret file is refused by `secret_reference::read_path` (`O_NOFOLLOW`).
    let (dir, real_api, real_app) = key_files();
    let link_api = dir.path().join("symlink-api-key");
    std::os::unix::fs::symlink(&real_api, &link_api).unwrap();
    let symlink_config = Config::fixture(WORKSPACE, server.origin.clone(), link_api, real_app);
    let symlink_failed = observe(
        &symlink_config,
        &settings,
        Instant::now() + Duration::from_secs(5),
    )
    .await;
    assert_eq!(symlink_failed.failure, Some(Failure::SecretUnreadable));

    let logs = String::from_utf8_lossy(&buffer.0.lock().unwrap()).into_owned();
    assert!(!logs.contains(API_KEY), "logs leaked API_KEY");
    assert!(!logs.contains(APP_KEY), "logs leaked APP_KEY");
}
