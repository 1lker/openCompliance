//! Unit tests for the Sophos Central connector: client authentication, `/whoami/v1` tenant
//! and dataRegion validation, pagination & rate-limit handling, roster joining, health/lastSeenAt
//! evaluation, portable export & offline replay, and secret scrubbing.

use std::{collections::BTreeMap, time::Duration};

use chrono::{Duration as ChronoDuration, Utc};
use url::Url;

use super::{
    Config, Failure,
    client::{ClientSecret, parse_official_data_region},
    observe,
    rules::{
        self, Endpoint, Inputs, JUDGE, Outcome, RULE, SERVICE_PRINCIPAL_READ_ONLY_ROLE,
        SourceError, assess, result,
    },
    test_support::{
        CLIENT_ID, CLIENT_SECRET, COVERED, FakeSophos, TENANT_ID, configured_settings, device,
        roster, secret_file,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CoverageReason, CoverageState, Provider, health::HealthState, portable},
    device_roster::Platform,
    test_settings::Settings,
};

fn base_inputs(observed_at: chrono::DateTime<Utc>) -> Inputs {
    let mut inputs = Inputs::empty(observed_at);
    inputs.tenant_id = Some(TENANT_ID.to_owned());
    inputs.data_region = Some("https://api-us03.central.sophos.com".to_owned());
    inputs
}

fn verify_portable(inputs: &Inputs, settings: &Settings, expected: Outcome) {
    let started_at = inputs.observed_at - ChronoDuration::seconds(2);
    let check = result(
        "northwind",
        inputs,
        &assess(inputs, settings),
        settings,
        started_at,
    );
    assert_eq!(check.outcome(), expected.contract());
    assert!(
        portable::fits("northwind", &check),
        "portable export exceeded MAX_BYTES"
    );
    let bundle = portable::export("northwind", &check).unwrap();
    let json_bytes = serde_json::to_vec(&bundle).unwrap();
    let verification = serde_json::from_slice::<portable::Bundle>(&json_bytes)
        .unwrap()
        .replay_judged([RULE], &[JUDGE])
        .unwrap();
    assert_eq!(verification.outcome, expected.contract());
}

#[test]
fn unreadable_listing_and_missing_roster_stay_insufficient_evidence_never_pass() {
    let now = Utc::now();
    let settings = configured_settings(7, 0, vec![]);

    let mut inputs = base_inputs(now);
    inputs.roster = Some(roster(
        Provider::JamfPro,
        true,
        vec![device(
            COVERED,
            Some("SN-1"),
            Some("mac-1.corp.example"),
            Platform::Macos,
        )],
    ));
    inputs.endpoints = vec![Endpoint {
        id: "ep-1".to_owned(),
        endpoint_type: Some("computer".to_owned()),
        hostname: Some("mac-1.corp.example".to_owned()),
        serial_number: None,
        os_is_server: Some(false),
        os_platform: Some("macOS".to_owned()),
        os_name: None,
        health_overall: Some("bad".to_owned()),
        threats_status: None,
        services_status: None,
        last_seen_at: Some(now),
        tamper_protection_enabled: Some(true),
    }];

    let check = |inputs: &Inputs| {
        result(
            "northwind",
            inputs,
            &assess(inputs, &settings),
            &settings,
            now,
        )
    };
    verify_portable(&inputs, &settings, Outcome::Failed);
    assert_eq!(check(&inputs).failing_resources()[0].id, "endpoint/ep-1");
    let mut mixed = inputs.clone();
    mixed.roster.as_mut().unwrap().roster.devices.push(device(
        "dev-unknown",
        Some("SN-2"),
        None,
        Platform::Other,
    ));
    assert_eq!(check(&mixed).outcome(), Outcome::Failed.contract());
    assert!(check(&mixed).failing_resources().is_empty());

    // A lastSeenAt in the future is unknown, not recent.
    let mut ahead = inputs.clone();
    ahead.endpoints[0].health_overall = Some("good".to_owned());
    verify_portable(&ahead, &settings, Outcome::Passed);
    ahead.endpoints[0].last_seen_at = Some(now + ChronoDuration::hours(1));
    verify_portable(&ahead, &settings, Outcome::InsufficientEvidence);

    for (error, expected_reason) in [
        (
            SourceError::Authentication,
            CoverageReason::CredentialRefused,
        ),
        (SourceError::RoleDenied, CoverageReason::MissingPermission),
        (SourceError::RateLimited, CoverageReason::RateLimit),
        (SourceError::PaginationGap, CoverageReason::PaginationGap),
        (SourceError::Unavailable, CoverageReason::SourceUnavailable),
        (
            SourceError::InvalidResponse,
            CoverageReason::SourceUnavailable,
        ),
        (
            SourceError::ResponseTooLarge,
            CoverageReason::SourceUnavailable,
        ),
    ] {
        inputs.endpoints_error = Some(error);
        assert!(check(&inputs).failing_resources().is_empty());
        let assessment = assess(&inputs, &settings);
        assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
        assert_eq!(assessment.coverage, CoverageState::Partial);
        assert_eq!(assessment.coverage_reasons, vec![expected_reason]);
        verify_portable(&inputs, &settings, Outcome::InsufficientEvidence);
    }

    // No device roster recorded
    let no_roster = base_inputs(now);
    let assessment = assess(&no_roster, &settings);
    assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(assessment.coverage, CoverageState::Unknown);
    verify_portable(&no_roster, &settings, Outcome::InsufficientEvidence);

    // Incomplete device roster
    let mut incomplete_roster = base_inputs(now);
    incomplete_roster.roster = Some(roster(Provider::JamfPro, false, vec![]));
    let assessment = assess(&incomplete_roster, &settings);
    assert_eq!(assessment.outcome, Outcome::InsufficientEvidence);
    assert_eq!(assessment.coverage, CoverageState::Unknown);
    verify_portable(&incomplete_roster, &settings, Outcome::InsufficientEvidence);
}

#[test]
fn official_data_region_validation_accepts_sophos_hosts_and_rejects_untrusted() {
    for valid in [
        "https://api-us01.central.sophos.com",
        "https://api-us03.central.sophos.com/",
        "https://api-eu01.central.sophos.com",
        "https://api-eu02.central.sophos.com",
        "https://api-ca01.central.sophos.com",
        "https://api-au01.central.sophos.com",
        "https://api-jp01.central.sophos.com",
        "https://api-br01.central.sophos.com",
        "https://api-in01.central.sophos.com",
    ] {
        assert!(
            parse_official_data_region(valid).is_some(),
            "expected {valid} valid"
        );
    }
    for invalid in [
        "http://api-us01.central.sophos.com",
        "https://api-us01.central.sophos.com:8443",
        "https://api-us01.central.sophos.com/endpoint",
        "https://user:pass@api-us01.central.sophos.com",
        "https://api.central.sophos.com",
        "https://evil.example.com",
        "https://127.0.0.1",
        "https://api-us01.central.sophos.com.evil.example",
    ] {
        assert!(
            parse_official_data_region(invalid).is_none(),
            "expected {invalid} rejected"
        );
    }
}

#[test]
fn config_validates_settings_and_never_leaks_secrets_in_debug() {
    let policy = AccessPolicy::new("http://127.0.0.1:3000", false, false).unwrap();
    let (_dir, secret_path) = secret_file();
    let secret_str = secret_path.display().to_string();

    let lookup = |entries: &[(&str, &str)]| {
        let map: BTreeMap<String, String> = entries
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        move |key: &str| map.get(key).cloned()
    };

    assert!(
        Config::from_settings(&policy, true, lookup(&[]))
            .unwrap()
            .is_none()
    );
    assert!(
        Config::from_settings(
            &policy,
            false,
            lookup(&[
                ("OPEN_COMPLIANCE_SOPHOS_CENTRAL_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_ID", CLIENT_ID),
                (
                    "OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE",
                    &secret_str
                ),
            ]),
        )
        .is_err()
    );
    let demo_policy = AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap();
    assert!(
        Config::from_settings(
            &demo_policy,
            true,
            lookup(&[
                ("OPEN_COMPLIANCE_SOPHOS_CENTRAL_WORKSPACE", "northwind"),
                ("OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_ID", CLIENT_ID),
                (
                    "OPEN_COMPLIANCE_SOPHOS_CENTRAL_CLIENT_SECRET_FILE",
                    &secret_str
                ),
            ]),
        )
        .is_err()
    );

    let cfg = Config::fixture(
        "northwind",
        Url::parse("http://127.0.0.1:9").unwrap(),
        CLIENT_ID,
        secret_path.clone(),
    );
    let debug = format!("{cfg:?}");
    assert!(!debug.contains(&secret_str));
    assert!(!debug.contains(CLIENT_SECRET));

    let secret = ClientSecret::new(CLIENT_SECRET).unwrap();
    assert!(!format!("{secret:?}").contains(CLIENT_SECRET));

    assert!(
        rules::CATALOG
            .how_to_fix
            .contains(SERVICE_PRINCIPAL_READ_ONLY_ROLE)
    );
    assert!(
        rules::CATALOG
            .how_to_fix
            .contains("Global Settings > Access Control")
    );
}

#[tokio::test]
async fn observe_refuses_symlink_oversized_and_fifo_secret_files() {
    let server = FakeSophos::spawn().await;
    let dir = tempfile::tempdir().unwrap();
    let settings = configured_settings(7, 0, vec![]);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

    // 1. Oversized (> 64 KiB) secret file is refused without unbounded read or HTTP call.
    let oversized = dir.path().join("oversized-secret");
    let over_cap = usize::try_from(crate::secret_file::MAX_CREDENTIAL_FILE_BYTES).unwrap() + 1;
    std::fs::write(&oversized, "a".repeat(over_cap)).unwrap();
    let oversized_cfg = Config::fixture("northwind", server.origin(), CLIENT_ID, oversized);
    let oversized_run = observe(&oversized_cfg, None, &settings, deadline).await;
    assert_eq!(oversized_run.failure, Some(Failure::SecretUnreadable));
    assert_eq!(oversized_run.health.state, HealthState::Revoked);
    assert_eq!(
        oversized_run.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert!(server.requests().is_empty());

    // 2. Symlink to an otherwise valid secret file is refused (O_NOFOLLOW).
    #[cfg(unix)]
    {
        let target = dir.path().join("real-secret");
        std::fs::write(&target, format!("{CLIENT_SECRET}\n")).unwrap();
        let symlink = dir.path().join("symlink-secret");
        std::os::unix::fs::symlink(&target, &symlink).unwrap();
        let link_cfg = Config::fixture("northwind", server.origin(), CLIENT_ID, symlink);
        let link_run = observe(&link_cfg, None, &settings, deadline).await;
        assert_eq!(link_run.failure, Some(Failure::SecretUnreadable));
        assert_eq!(link_run.health.state, HealthState::Revoked);
        assert_eq!(
            link_run.receipt.assessment.outcome,
            Outcome::InsufficientEvidence
        );
        assert!(server.requests().is_empty());

        // 3. FIFO is refused immediately without blocking the Tokio runtime.
        let fifo = dir.path().join("fifo-secret");
        let status = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(status.success());
        let fifo_cfg = Config::fixture("northwind", server.origin(), CLIENT_ID, fifo);
        let fifo_run = tokio::time::timeout(
            Duration::from_secs(2),
            observe(&fifo_cfg, None, &settings, deadline),
        )
        .await
        .expect("observe must not block on a FIFO secret path");
        assert_eq!(fifo_run.failure, Some(Failure::SecretUnreadable));
        assert_eq!(fifo_run.health.state, HealthState::Revoked);
        assert!(server.requests().is_empty());
    }
}
