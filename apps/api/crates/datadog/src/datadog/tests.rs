//! Unit tests for the Datadog connector: official site SSRF validation, key redaction,
//! error classification, pagination and body caps, rate-limit backoff, pure rule evaluation,
//! Flex Logs total-retention semantics, portable export trimming, and offline replay.

use std::{
    io,
    sync::{Arc, Mutex},
    time::Duration,
};

use open_compliance_google_workspace::portable::digest;
use serde_json::json;
use tokio::time::Instant;
use tracing_subscriber::fmt::MakeWriter;

use super::{
    Config, Failure,
    client::{ApiKey, AppKey, OFFICIAL_SITES, parse_site, site_label},
    observe,
    rules::{JUDGE, Outcome, RULE, result},
    run_complete,
    test_support::{
        API_KEY, APP_KEY, FakeDatadog, MONITORS_FIRST_PAGE, Page, SECURITY_RULES_FIRST_PAGE,
        key_files, key_files_with, monitor, security_rule, security_rules_page, settings_with,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{
        CoverageState, Outcome as ContractOutcome, health::HealthState, portable,
    },
    token_account::TokenAccount,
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

    let failed_ids = |inputs: &super::rules::Inputs| {
        result(
            WORKSPACE,
            config.site(),
            &config.target_name(),
            inputs,
            &super::rules::assess(inputs, &settings),
            &settings,
            collected.started_at,
        )
        .failing_resources()
        .iter()
        .map(|resource| resource.id.clone())
        .collect::<Vec<_>>()
    };
    let mut inputs = collected.receipt.inputs.clone();
    inputs.indexes[0].standard_retention_days = Some(1);
    inputs.archives[0].state = super::rules::ArchiveState::Failing;
    inputs.monitors[0].muted_all_indefinitely = true;
    assert_eq!(failed_ids(&inputs), ["archive/arch-1", "log-index/main"]);
    inputs.security_rules[0].is_enabled = false;
    assert_eq!(
        failed_ids(&inputs),
        [
            "archive/arch-1",
            "log-index/main",
            "monitor/101",
            "security-rule/rule-iam-1"
        ]
    );
    inputs.monitors.clear();
    inputs.security_rules.clear();
    assert!(failed_ids(&inputs).is_empty());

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

    // A rule deleted while the pages are read lowers the total and moves another one, never read,
    // onto the first page.
    let rules = (0..100)
        .map(|n| {
            security_rule(
                &format!("r-{n}"),
                "Rule",
                true,
                false,
                "log_detection",
                "high",
            )
        })
        .collect();
    server.set(
        SECURITY_RULES_FIRST_PAGE,
        vec![Page::ok(security_rules_page(rules, Some(101), None))],
    );
    server.set(
        &SECURITY_RULES_FIRST_PAGE.replace("%5D=0", "%5D=1"),
        vec![Page::ok(security_rules_page(vec![], Some(100), None))],
    );
    let shrunk = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(
        shrunk.receipt.inputs.security_rules_error,
        Some(super::rules::SourceError::PaginationGap)
    );

    // A rule added meanwhile only repeats one on the next page, which is read on.
    let added = ["r-99", "r-100"]
        .map(|id| security_rule(id, "Rule", true, false, "log_detection", "high"))
        .to_vec();
    server.set(
        &SECURITY_RULES_FIRST_PAGE.replace("%5D=0", "%5D=1"),
        vec![Page::ok(security_rules_page(added, Some(101), None))],
    );
    let repeated = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    assert_eq!(repeated.receipt.inputs.security_rules_error, None);
    assert_eq!(repeated.receipt.inputs.security_rules.len(), 101);

    // Monitors come without a total: one that moved onto a page already read is found by the
    // second look at that page.
    let monitors = |ids: std::ops::Range<i64>| {
        let page: Vec<_> = ids
            .map(|id| monitor(id, "Log alert", "log alert", Some(2), json!({})))
            .collect();
        Page::ok(json!(page))
    };
    server.set(
        MONITORS_FIRST_PAGE,
        vec![monitors(0..100), monitors(1..101)],
    );
    let next = MONITORS_FIRST_PAGE.replace("page=0", "page=1");
    server.set(&next, vec![monitors(101..102)]);
    let moved = observe(&config, &settings, Instant::now() + Duration::from_secs(10)).await;
    let inputs = &moved.receipt.inputs;
    assert_eq!(
        inputs.monitors_error,
        Some(super::rules::SourceError::PaginationGap)
    );
    assert_eq!(inputs.monitors.len(), 102);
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
