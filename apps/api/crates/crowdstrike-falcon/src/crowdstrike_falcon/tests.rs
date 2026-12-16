//! Unit and synthetic HTTP tests for the CrowdStrike Falcon connector (`IAN-224`).
//! No test calls a live CrowdStrike Falcon API.

use std::time::Duration;

use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, Utc};
use open_compliance_google_workspace::portable::digest;
use serde_json::json;

use super::{
    Config, Failure,
    client::ClientSecret,
    observe,
    rules::{
        self, EXCLUDED_SERIAL_NUMBERS, MAX_COMPUTERS_WITHOUT_SERIAL, MAX_DAYS_SINCE_LAST_SEEN,
        Outcome, SourceError,
    },
    test_support::{
        ACCESS_TOKEN, CLIENT_ID, CLIENT_SECRET, COVERED, CapturedLogs, FakeFalcon,
        HOSTS_FIRST_PAGE, Page, UNMATCHED, complete_roster, host, hosts_page, northwind_roster,
        roster_device, secret_file, secret_file_with, settings_with,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CoverageReason, CoverageState, Provider, health::HealthState, portable},
    device_roster::{Platform, Recorded},
    test_settings::{Settings, Value as SettingValue},
};

const WORKSPACE: &str = "northwind";
const FAST_BACKOFF: Duration = Duration::from_millis(1);

async fn run_fixture(
    fake: &FakeFalcon,
    roster: Option<Recorded>,
    settings: &Settings,
) -> super::Collected {
    let (_dir, file) = secret_file();
    let config = Config::fixture_with_backoff(
        WORKSPACE,
        fake.origin.clone(),
        CLIENT_ID,
        file,
        FAST_BACKOFF,
    );
    observe(&config, roster, settings, super::deadline()).await
}

fn verify_portable(
    config: &Config,
    collected: &super::Collected,
) -> (portable::Bundle, portable::Verification) {
    let check = rules::result(
        WORKSPACE,
        config.base_url(),
        &config.target_name(),
        &collected.receipt.inputs,
        &collected.receipt.assessment,
        &collected.settings,
        collected.started_at,
    );
    assert!(portable::fits(WORKSPACE, &check));
    let bundle = portable::export(WORKSPACE, &check).unwrap();
    let bytes = serde_json::to_vec(&bundle).unwrap();
    let expected = digest(&bytes);
    let verified =
        portable::verify_judged(bytes.as_slice(), &expected, [rules::RULE], &[rules::JUDGE])
            .unwrap();
    assert_eq!(verified.outcome, check.outcome());
    (bundle, verified)
}

fn env_reader(values: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let values: Vec<(String, String)> = values
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    move |key| {
        values
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value.clone())
    }
}

#[tokio::test]
async fn unmatched_computer_and_empty_falcon_tenant_fail() {
    let now = Utc::now();
    let roster = complete_roster(
        Provider::Rippling,
        now,
        vec![
            roster_device(COVERED, Some("SN-1"), Some("a.example"), Platform::Macos),
            roster_device(UNMATCHED, Some("SN-2"), Some("b.example"), Platform::Linux),
        ],
    );
    let settings = settings_with(Some(7), None, Some(vec![]));

    // One computer matched, one with no Falcon host -> Failed.
    let fake = FakeFalcon::start().await;
    fake.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![host(
                "aid-1",
                Some("SN-1"),
                Some("a.example"),
                Some(now - ChronoDuration::hours(1)),
            )],
            None,
            None,
            Some(1),
            Vec::new(),
        ))],
    );
    let collected = run_fixture(&fake, Some(roster.clone()), &settings).await;
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(collected.receipt.assessment.unmatched, 1);
    assert_eq!(
        collected.receipt.assessment.unmatched_computers,
        [UNMATCHED]
    );

    // Clean empty tenant (`total: Some(0)`, `resources: []`) with in-scope computers -> Failed.
    let empty_fake = FakeFalcon::start().await;
    empty_fake.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            Vec::new(),
            None,
            None,
            Some(0),
            Vec::new(),
        ))],
    );
    let empty_collected = run_fixture(&empty_fake, Some(roster), &settings).await;
    assert_eq!(empty_collected.receipt.inputs.hosts_error, None);
    assert_eq!(empty_collected.receipt.assessment.outcome, Outcome::Failed);
    assert_eq!(
        empty_collected.receipt.assessment.coverage,
        CoverageState::Complete
    );
    assert_eq!(empty_collected.receipt.assessment.unmatched, 2);
}

#[tokio::test]
async fn expired_client_and_unreadable_secret_revoke_health_with_reason_none() {
    let now = Utc::now();
    let settings = settings_with(Some(7), Some(1), Some(vec![]));

    // 1. 401 on /oauth2/token -> TokenRefused, HealthState::Revoked, reason: None.
    let fake = FakeFalcon::start().await;
    fake.refuse_client();
    let collected = run_fixture(&fake, Some(northwind_roster(now)), &settings).await;
    assert_eq!(collected.failure, Some(Failure::TokenRefused));
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert_eq!(collected.health.reason, None);
    assert_eq!(
        collected.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected.receipt.assessment.coverage_reasons,
        [CoverageReason::SourceUnavailable]
    );
    assert_eq!(fake.hits(HOSTS_FIRST_PAGE), 0);

    // 2. 400 invalid_client on /oauth2/token -> TokenRefused, HealthState::Revoked, reason: None.
    let bad_client = FakeFalcon::start().await;
    bad_client.set_token_pages(vec![Page::json_status(
        StatusCode::BAD_REQUEST,
        json!({"error": "invalid_client", "error_description": "client secret expired"}),
    )]);
    let collected = run_fixture(&bad_client, Some(northwind_roster(now)), &settings).await;
    assert_eq!(collected.failure, Some(Failure::TokenRefused));
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert_eq!(collected.health.reason, None);

    // 3. 401 on GET /devices/combined/devices/v1 -> Authentication, Revoked, reason: None.
    let expired_bearer = FakeFalcon::start().await;
    expired_bearer.set(
        HOSTS_FIRST_PAGE,
        vec![Page::status(StatusCode::UNAUTHORIZED)],
    );
    let collected = run_fixture(&expired_bearer, Some(northwind_roster(now)), &settings).await;
    assert_eq!(collected.failure, None);
    assert_eq!(
        collected.receipt.inputs.hosts_error,
        Some(SourceError::Authentication)
    );
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert_eq!(collected.health.reason, None);

    // 4. Unreadable secret file -> SecretUnreadable, Revoked, reason: None, zero HTTP calls.
    let missing_file_fake = FakeFalcon::start().await;
    let dir = tempfile::tempdir().unwrap();
    let config = Config::fixture(
        WORKSPACE,
        missing_file_fake.origin.clone(),
        CLIENT_ID,
        dir.path().join("does-not-exist"),
    );
    let collected = observe(
        &config,
        Some(northwind_roster(now)),
        &settings,
        super::deadline(),
    )
    .await;
    assert_eq!(collected.failure, Some(Failure::SecretUnreadable));
    assert_eq!(collected.health.state, HealthState::Revoked);
    assert_eq!(collected.health.reason, None);
    assert_eq!(missing_file_fake.token_hits(), 0);
    verify_portable(&config, &collected);
}

#[tokio::test]
async fn no_client_secret_token_or_secret_path_reaches_logs_debug_receipt_or_record() {
    let (captured, _guard) = CapturedLogs::start();

    let now = Utc::now();
    let fake = FakeFalcon::start().await;
    fake.serve_all_covered(now);
    let (_dir, file) = secret_file();
    let file_path = file.display().to_string();
    let config = Config::fixture_with_backoff(
        WORKSPACE,
        fake.origin.clone(),
        CLIENT_ID,
        file,
        FAST_BACKOFF,
    );
    let settings = settings_with(Some(7), Some(1), Some(vec!["SN-LOANER-05"]));

    let collected = observe(
        &config,
        Some(northwind_roster(now)),
        &settings,
        super::deadline(),
    )
    .await;
    let secret = ClientSecret::new(CLIENT_SECRET).unwrap();
    let token = super::client::Falcon::new(fake.origin.clone())
        .unwrap()
        .token(CLIENT_ID, &secret, super::deadline())
        .await
        .unwrap();
    tracing::info!(?config, ?secret, ?token, "logged falcon config");

    let (bundle, _) = verify_portable(&config, &collected);
    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let bundle_json = serde_json::to_string(&bundle).unwrap();
    let config_debug = format!("{config:?}");
    let secret_debug = format!("{secret:?}");
    let token_debug = format!("{token:?}");
    let logs = captured.text();

    let observed_secrets = fake.secrets();
    assert!(
        observed_secrets.iter().any(|s| s == CLIENT_SECRET),
        "server should have seen client_secret"
    );
    assert!(
        observed_secrets.iter().any(|s| s == ACCESS_TOKEN),
        "server should have issued access_token"
    );
    assert!(logs.contains("logged falcon config"));

    for surface in [
        &receipt_json,
        &bundle_json,
        &config_debug,
        &secret_debug,
        &token_debug,
        &logs,
    ] {
        for forbidden in [CLIENT_SECRET, ACCESS_TOKEN, file_path.as_str()] {
            assert!(
                !surface.contains(forbidden),
                "secret material leaked into output"
            );
        }
    }
}

#[test]
fn deployment_config_validates_official_cloud_origins_and_security_boundaries() {
    let policy = AccessPolicy::new("http://localhost:3000", false, false).unwrap();
    assert!(
        Config::from_settings(&policy, true, env_reader(&[]))
            .unwrap()
            .is_none()
    );

    for (url, expected_base, expected_label) in [
        (
            "https://api.crowdstrike.com",
            "https://api.crowdstrike.com",
            "us-1",
        ),
        (
            "https://api.crowdstrike.com/",
            "https://api.crowdstrike.com",
            "us-1",
        ),
        (
            "https://api.us-2.crowdstrike.com",
            "https://api.us-2.crowdstrike.com",
            "us-2",
        ),
        (
            "https://api.eu-1.crowdstrike.com",
            "https://api.eu-1.crowdstrike.com",
            "eu-1",
        ),
        (
            "https://api.laggar.gcw.crowdstrike.com",
            "https://api.laggar.gcw.crowdstrike.com",
            "us-gov-1",
        ),
    ] {
        let cfg = Config::from_settings(
            &policy,
            true,
            env_reader(&[
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL", url),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID",
                    "client-1234",
                ),
                (
                    "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
                    "/run/secrets/falcon-secret",
                ),
            ]),
        )
        .unwrap()
        .unwrap();
        assert_eq!(cfg.workspace(), "northwind");
        assert_eq!(cfg.base_url(), expected_base);
        assert_eq!(cfg.cloud_label(), expected_label);
        assert_eq!(
            cfg.target_name(),
            format!("CrowdStrike Falcon ({expected_label})")
        );
        assert!(!format!("{cfg:?}").contains("/run/secrets"));
    }

    let valid = [
        ("OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_WORKSPACE", "northwind"),
        (
            "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_BASE_URL",
            "https://api.crowdstrike.com",
        ),
        (
            "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_ID",
            "client-1234",
        ),
        (
            "OPEN_COMPLIANCE_CROWDSTRIKE_FALCON_CLIENT_SECRET_FILE",
            "/run/secrets/falcon-secret",
        ),
    ];

    // Missing shared OIDC or public demo mode is refused.
    assert!(Config::from_settings(&policy, false, env_reader(&valid)).is_err());
    let demo = AccessPolicy::new("http://localhost:3000", true, true).unwrap();
    assert!(Config::from_settings(&demo, true, env_reader(&valid)).is_err());

    // Invalid base URLs, demo workspace, invalid client IDs, or blank secret path are refused.
    for bad_url in [
        "http://api.crowdstrike.com",
        "https://evil.example.com",
        "https://api.crowdstrike.com/oauth2",
        "https://api.crowdstrike.com?foo=bar",
        "https://api.crowdstrike.com#frag",
        "https://user:pass@api.crowdstrike.com",
        "https://api.crowdstrike.com:8443",
    ] {
        let mut settings = valid;
        settings[1].1 = bad_url;
        assert!(
            Config::from_settings(&policy, true, env_reader(&settings)).is_err(),
            "should reject {bad_url}"
        );
    }

    let mut demo_ws = valid;
    demo_ws[0].1 = "demo";
    assert!(Config::from_settings(&policy, true, env_reader(&demo_ws)).is_err());

    let mut bad_client_id = valid;
    bad_client_id[2].1 = "client with space";
    assert!(Config::from_settings(&policy, true, env_reader(&bad_client_id)).is_err());

    let mut blank_secret_file = valid;
    blank_secret_file[3].1 = "   ";
    assert!(Config::from_settings(&policy, true, env_reader(&blank_secret_file)).is_err());

    // Blank secret file contents yield SecretUnreadable at run time.
    let (_dir, blank_file) = secret_file_with("   \n");
    assert!(ClientSecret::new(&std::fs::read_to_string(blank_file).unwrap()).is_none());

    // Parameter validators accept valid test setting values and refuse wrong kinds.
    assert!(MAX_DAYS_SINCE_LAST_SEEN.accepts(&SettingValue::Days { days: 7 }));
    assert!(MAX_COMPUTERS_WITHOUT_SERIAL.accepts(&SettingValue::Count { count: 0 }));
    assert!(MAX_COMPUTERS_WITHOUT_SERIAL.accepts(&SettingValue::Count { count: 5 }));
    assert!(!MAX_COMPUTERS_WITHOUT_SERIAL.accepts(&SettingValue::Range { min: 0, max: 5 }));
    assert!(EXCLUDED_SERIAL_NUMBERS.accepts(&SettingValue::Names {
        names: vec!["SN-1".to_owned()],
    }));
}
