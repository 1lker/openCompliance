//! Unit and synthetic HTTP tests for the CrowdStrike Falcon connector (`IAN-224`).
//! No test calls a live CrowdStrike Falcon API.

use std::time::Duration;

use axum::http::StatusCode;
use chrono::Utc;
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
        ACCESS_TOKEN, CLIENT_ID, CLIENT_SECRET, CapturedLogs, FakeFalcon, HOSTS_FIRST_PAGE, Page,
        after_page, host, hosts_page, northwind_roster, offset_page, secret_file, secret_file_with,
        sensor_update_policies_path, settings_with, spotlight_vulnerabilities_path,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CoverageReason, health::HealthState, portable},
    device_roster::Recorded,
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
        [CoverageReason::CredentialRefused]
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

    // 5. A policy deleted while the pages are read lowers the total and moves another one, never
    //    read, onto the first page.
    let shrinking = FakeFalcon::start().await;
    shrinking.serve_extra_endpoints_empty();
    let policy = json!({ "id": "policy-1", "name": "Default", "platform_name": "Mac" });
    for (path, policies, offset, total) in [
        (sensor_update_policies_path(None), vec![policy], 0, 2),
        (sensor_update_policies_path(Some("1")), vec![], 1, 1),
    ] {
        shrinking.set(
            &path,
            vec![Page::ok(offset_page(
                policies,
                Some(offset),
                None,
                Some(total),
                vec![],
            ))],
        );
    }
    shrinking.set(
        HOSTS_FIRST_PAGE,
        vec![Page::ok(hosts_page(
            vec![host("aid-1", None, None, Some(now))],
            None,
            None,
            Some(1),
            vec![],
        ))],
    );
    // A cursor that brings an empty page does not prove that the rest closed, whatever total the
    // empty page states.
    let vulnerability = json!({
        "id": "vuln-1",
        "aid": "aid-1",
        "status": "open",
        "created_timestamp": now.to_rfc3339(),
        "updated_timestamp": now.to_rfc3339(),
    });
    for (path, found, cursor, total) in [
        (
            spotlight_vulnerabilities_path(None),
            vec![vulnerability],
            Some("next"),
            2,
        ),
        (
            spotlight_vulnerabilities_path(Some("next")),
            vec![],
            None,
            1,
        ),
    ] {
        shrinking.set(
            &path,
            vec![Page::ok(after_page(
                found,
                cursor,
                None,
                Some(total),
                vec![],
            ))],
        );
    }
    let collected = run_fixture(&shrinking, Some(northwind_roster(now)), &settings).await;
    let mut inputs = collected.receipt.inputs;
    assert_eq!(
        inputs.spotlight_vulnerabilities_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        inputs.sensor_update_policies_error,
        Some(SourceError::PaginationGap)
    );
    // The host that was read has no policy at all, which no unread policy changes. Assigned to a
    // policy that was not read, it is undecided.
    let read = super::sensor_uninstall_protection::assess(&inputs);
    assert_eq!(read.outcome, Outcome::Failed);
    assert_eq!(read.coverage_reasons, vec![CoverageReason::PaginationGap]);
    inputs.hosts[0].sensor_update_policy = Some(super::rules::HostSensorUpdatePolicy {
        policy_id: Some("policy-2".to_owned()),
        applied: Some(true),
        exempt: None,
        uninstall_protection: None,
    });
    assert_eq!(
        super::sensor_uninstall_protection::assess(&inputs).outcome,
        Outcome::InsufficientEvidence
    );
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
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    // A last_seen in the future is unknown, not recent.
    let mut ahead = collected.receipt.inputs.clone();
    for host in &mut ahead.hosts {
        host.last_seen = Some(ahead.observed_at + chrono::Duration::hours(1));
    }
    let assessment = rules::assess(&ahead, &settings);
    assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(assessment.covered, 0);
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
