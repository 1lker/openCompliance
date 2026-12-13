//! Unit tests for the Sophos Central connector: client authentication, `/whoami/v1` tenant
//! and dataRegion validation, pagination & rate-limit handling, roster joining, health/lastSeenAt
//! evaluation, portable export & offline replay, and secret scrubbing.

use std::{collections::BTreeMap, time::Duration};

use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, Utc};
use serde_json::json;
use url::Url;

use super::{
    Config, Failure,
    client::{ClientSecret, SophosCentral, parse_official_data_region},
    observe,
    rules::{
        self, Endpoint, Inputs, JUDGE, MatchedBy, Outcome, RULE, Receipt,
        SERVICE_PRINCIPAL_READ_ONLY_ROLE, SourceError, Standing, assess, result,
    },
    test_support::{
        ACCESS_TOKEN, CLIENT_ID, CLIENT_SECRET, COVERED, ENDPOINTS_FIRST_PAGE, EXCLUDED,
        FakeSophos, NO_SERIAL, PHONE, STALE, TENANT_ID, UNHEALTHY, UNMATCHED, configured_settings,
        device, endpoint, endpoints_page, endpoints_page_path, endpoints_page_with_max_size,
        roster, secret_file, secret_file_with, unset_settings, whoami_body,
    },
};
use crate::{
    access::AccessPolicy,
    connector_contract::{CoverageReason, CoverageState, Provider, health::HealthState, portable},
    device_roster::Platform,
    test_settings::{Settings, Value as SettingValue},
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
fn all_matched_healthy_and_within_window_passes_and_replays_offline() {
    let now = Utc::now();
    let settings = configured_settings(7, 0, vec![]);
    let mut inputs = base_inputs(now);
    inputs.roster = Some(roster(
        Provider::JamfPro,
        true,
        vec![
            device(
                COVERED,
                Some("C02-001"),
                Some("mac-001.corp.example"),
                Platform::Macos,
            ),
            device(
                "dev-win",
                Some("SN-WIN-02"),
                Some("win-002.corp.example"),
                Platform::Windows,
            ),
            device(PHONE, Some("SN-PHONE"), Some("iphone-1"), Platform::Ios),
        ],
    ));
    inputs.endpoints = vec![
        Endpoint {
            id: "ep-1".to_owned(),
            endpoint_type: Some("computer".to_owned()),
            hostname: Some("mac-001.corp.example".to_owned()),
            serial_number: None,
            os_is_server: Some(false),
            os_platform: Some("macOS".to_owned()),
            os_name: Some("macOS 15".to_owned()),
            health_overall: Some("good".to_owned()),
            threats_status: Some("good".to_owned()),
            services_status: Some("good".to_owned()),
            last_seen_at: Some(now - ChronoDuration::hours(2)),
            tamper_protection_enabled: Some(true),
        },
        Endpoint {
            id: "ep-2".to_owned(),
            endpoint_type: Some("computer".to_owned()),
            hostname: Some("win-002.corp.example".to_owned()),
            serial_number: Some("sn-win-02".to_owned()),
            os_is_server: Some(false),
            os_platform: Some("windows".to_owned()),
            os_name: Some("Windows 11".to_owned()),
            health_overall: Some("good".to_owned()),
            threats_status: Some("good".to_owned()),
            services_status: Some("good".to_owned()),
            last_seen_at: Some(now - ChronoDuration::days(6)),
            tamper_protection_enabled: Some(true),
        },
        Endpoint {
            id: "ep-extra-server".to_owned(),
            endpoint_type: Some("server".to_owned()),
            hostname: Some("db-01.corp.example".to_owned()),
            serial_number: None,
            os_is_server: Some(true),
            os_platform: Some("linux".to_owned()),
            os_name: Some("Ubuntu 24.04".to_owned()),
            health_overall: Some("good".to_owned()),
            threats_status: Some("good".to_owned()),
            services_status: Some("good".to_owned()),
            last_seen_at: Some(now - ChronoDuration::minutes(10)),
            tamper_protection_enabled: Some(true),
        },
    ];

    let assessment = assess(&inputs, &settings);
    assert_eq!(assessment.outcome, Outcome::Passed);
    assert_eq!(assessment.coverage, CoverageState::Complete);
    assert_eq!(assessment.in_scope, 2);
    assert_eq!(assessment.covered, 2);
    assert_eq!(assessment.unmatched, 0);
    assert_eq!(assessment.stale, 0);
    assert_eq!(assessment.unhealthy, 0);
    assert!(assessment.unmatched_computers.is_empty());
    assert_eq!(assessment.unmatched_endpoints.len(), 1);
    assert_eq!(assessment.unmatched_endpoints[0].id, "ep-extra-server");

    let mac = assessment
        .computers
        .iter()
        .find(|c| c.device_id == COVERED)
        .unwrap();
    assert_eq!(mac.matched_by, Some(MatchedBy::Hostname));
    assert_eq!(mac.standing, Standing::Covered);
    assert_eq!(mac.health_overall.as_deref(), Some("good"));

    let win = assessment
        .computers
        .iter()
        .find(|c| c.device_id == "dev-win")
        .unwrap();
    assert_eq!(win.matched_by, Some(MatchedBy::Serial));
    assert_eq!(win.standing, Standing::Covered);

    let receipt = Receipt::new(inputs.clone(), &settings);
    assert_eq!(receipt.replay(&settings).outcome, Outcome::Passed);
    assert_eq!(receipt.replay_recorded(), Some(Outcome::Passed));
    verify_portable(&inputs, &settings, Outcome::Passed);
}

#[test]
fn missing_sensor_stale_sensor_and_unhealthy_sensor_fail_and_replay_offline() {
    let now = Utc::now();
    let settings = configured_settings(7, 0, vec![]);

    // 1. Computer without a sensor -> Failed
    let mut unmatched_inputs = base_inputs(now);
    unmatched_inputs.roster = Some(roster(
        Provider::Intune,
        true,
        vec![
            device(
                COVERED,
                Some("SN-1"),
                Some("host-1.corp.example"),
                Platform::Windows,
            ),
            device(
                UNMATCHED,
                Some("SN-2"),
                Some("host-2.corp.example"),
                Platform::Windows,
            ),
        ],
    ));
    unmatched_inputs.endpoints = vec![Endpoint {
        id: "ep-1".to_owned(),
        endpoint_type: Some("computer".to_owned()),
        hostname: Some("host-1.corp.example".to_owned()),
        serial_number: None,
        os_is_server: Some(false),
        os_platform: Some("windows".to_owned()),
        os_name: None,
        health_overall: Some("good".to_owned()),
        threats_status: None,
        services_status: None,
        last_seen_at: Some(now - ChronoDuration::hours(1)),
        tamper_protection_enabled: Some(true),
    }];
    let unmatched_assess = assess(&unmatched_inputs, &settings);
    assert_eq!(unmatched_assess.outcome, Outcome::Failed);
    assert_eq!(unmatched_assess.unmatched, 1);
    assert_eq!(
        unmatched_assess.unmatched_computers,
        vec![UNMATCHED.to_owned()]
    );
    assert_eq!(
        Receipt::new(unmatched_inputs.clone(), &settings).replay_recorded(),
        Some(Outcome::Failed)
    );
    verify_portable(&unmatched_inputs, &settings, Outcome::Failed);

    // 2. Stale sensor -> Failed
    let mut stale_inputs = base_inputs(now);
    stale_inputs.roster = Some(roster(
        Provider::Intune,
        true,
        vec![device(
            STALE,
            Some("SN-STALE"),
            Some("stale.corp.example"),
            Platform::Macos,
        )],
    ));
    stale_inputs.endpoints = vec![Endpoint {
        id: "ep-stale".to_owned(),
        endpoint_type: Some("computer".to_owned()),
        hostname: Some("stale.corp.example".to_owned()),
        serial_number: None,
        os_is_server: Some(false),
        os_platform: Some("macOS".to_owned()),
        os_name: None,
        health_overall: Some("good".to_owned()),
        threats_status: None,
        services_status: None,
        last_seen_at: Some(now - ChronoDuration::days(10)),
        tamper_protection_enabled: Some(true),
    }];
    let stale_assess = assess(&stale_inputs, &settings);
    assert_eq!(stale_assess.outcome, Outcome::Failed);
    assert_eq!(stale_assess.stale, 1);
    assert_eq!(stale_assess.computers[0].standing, Standing::Stale);
    assert_eq!(
        Receipt::new(stale_inputs.clone(), &settings).replay_recorded(),
        Some(Outcome::Failed)
    );
    verify_portable(&stale_inputs, &settings, Outcome::Failed);

    // 3. Unhealthy sensor (health.overall = "bad" / "suspicious") -> Failed
    for health in ["bad", "suspicious"] {
        let mut unhealthy_inputs = base_inputs(now);
        unhealthy_inputs.roster = Some(roster(
            Provider::Rippling,
            true,
            vec![device(
                UNHEALTHY,
                Some("SN-BAD"),
                Some("bad.corp.example"),
                Platform::Windows,
            )],
        ));
        unhealthy_inputs.endpoints = vec![Endpoint {
            id: "ep-bad".to_owned(),
            endpoint_type: Some("computer".to_owned()),
            hostname: Some("bad.corp.example".to_owned()),
            serial_number: None,
            os_is_server: Some(false),
            os_platform: Some("windows".to_owned()),
            os_name: None,
            health_overall: Some(health.to_owned()),
            threats_status: Some(health.to_owned()),
            services_status: Some("good".to_owned()),
            last_seen_at: Some(now - ChronoDuration::minutes(15)),
            tamper_protection_enabled: Some(true),
        }];
        let unhealthy_assess = assess(&unhealthy_inputs, &settings);
        assert_eq!(unhealthy_assess.outcome, Outcome::Failed);
        assert_eq!(unhealthy_assess.unhealthy, 1);
        assert_eq!(unhealthy_assess.computers[0].standing, Standing::Unhealthy);
        verify_portable(&unhealthy_inputs, &settings, Outcome::Failed);
    }
}

#[test]
fn unreadable_listing_and_missing_roster_stay_insufficient_evidence_never_pass() {
    let now = Utc::now();
    let settings = configured_settings(7, 0, vec![]);

    for (error, expected_reason) in [
        (
            SourceError::Authentication,
            CoverageReason::SourceUnavailable,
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
            health_overall: Some("good".to_owned()),
            threats_status: None,
            services_status: None,
            last_seen_at: Some(now),
            tamper_protection_enabled: Some(true),
        }];
        inputs.endpoints_error = Some(error);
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
fn large_fleet_fits_portable_export_and_replays_accurately() {
    let now = Utc::now();
    let settings = configured_settings(7, 0, vec![]);
    let mut devices = Vec::new();
    let mut endpoints = Vec::new();
    for i in 0..450 {
        let hostname = format!("host-{i:04}.northwind.example");
        let serial = format!("SN-{i:04}");
        devices.push(device(
            &format!("dev-{i:04}"),
            Some(&serial),
            Some(&hostname),
            Platform::Macos,
        ));
        if i != 449 {
            endpoints.push(Endpoint {
                id: format!("ep-{i:04}"),
                endpoint_type: Some("computer".to_owned()),
                hostname: Some(hostname),
                serial_number: None,
                os_is_server: Some(false),
                os_platform: Some("macOS".to_owned()),
                os_name: None,
                health_overall: Some("good".to_owned()),
                threats_status: None,
                services_status: None,
                last_seen_at: Some(now - ChronoDuration::hours(2)),
                tamper_protection_enabled: Some(true),
            });
        }
    }
    let mut inputs = base_inputs(now);
    inputs.roster = Some(roster(Provider::JamfPro, true, devices));
    inputs.endpoints = endpoints;

    let assessment = assess(&inputs, &settings);
    assert_eq!(assessment.outcome, Outcome::Failed);
    let check = result(
        "northwind",
        &inputs,
        &assessment,
        &settings,
        now - ChronoDuration::seconds(1),
    );
    assert!(portable::fits("northwind", &check));
    assert!(
        check
            .observations()
            .iter()
            .any(|obs| obs.key == "computers-not-listed")
    );
    verify_portable(&inputs, &settings, Outcome::Failed);
}

#[test]
fn excluded_serial_and_no_serial_and_ambiguous_edges_behave_safely() {
    let now = Utc::now();

    // Excluded serial allows fleet to pass even if that device has no sensor.
    let mut inputs = base_inputs(now);
    inputs.roster = Some(roster(
        Provider::JamfPro,
        true,
        vec![
            device(
                COVERED,
                Some("SN-OK"),
                Some("ok.corp.example"),
                Platform::Macos,
            ),
            device(
                EXCLUDED,
                Some("SN-EXEMPT"),
                Some("exempt.corp.example"),
                Platform::Macos,
            ),
        ],
    ));
    inputs.endpoints = vec![Endpoint {
        id: "ep-ok".to_owned(),
        endpoint_type: Some("computer".to_owned()),
        hostname: Some("ok.corp.example".to_owned()),
        serial_number: None,
        os_is_server: Some(false),
        os_platform: Some("macOS".to_owned()),
        os_name: None,
        health_overall: Some("good".to_owned()),
        threats_status: None,
        services_status: None,
        last_seen_at: Some(now - ChronoDuration::hours(1)),
        tamper_protection_enabled: Some(true),
    }];
    let settings_ex = configured_settings(7, 0, vec!["sn-exempt"]);
    let res = assess(&inputs, &settings_ex);
    assert_eq!(res.outcome, Outcome::Passed);
    assert_eq!(res.excluded, 1);
    assert_eq!(res.covered, 1);
    verify_portable(&inputs, &settings_ex, Outcome::Passed);

    // Computer without serial blocked when maxComputersWithoutSerial = 0, passes when = 1.
    let mut no_serial_inputs = base_inputs(now);
    no_serial_inputs.roster = Some(roster(
        Provider::JamfPro,
        true,
        vec![device(
            NO_SERIAL,
            None,
            Some("noserial.corp.example"),
            Platform::Linux,
        )],
    ));
    no_serial_inputs.endpoints = vec![Endpoint {
        id: "ep-ns".to_owned(),
        endpoint_type: Some("computer".to_owned()),
        hostname: Some("noserial.corp.example".to_owned()),
        serial_number: None,
        os_is_server: Some(false),
        os_platform: Some("linux".to_owned()),
        os_name: None,
        health_overall: Some("good".to_owned()),
        threats_status: None,
        services_status: None,
        last_seen_at: Some(now - ChronoDuration::hours(1)),
        tamper_protection_enabled: Some(true),
    }];
    assert_eq!(
        assess(&no_serial_inputs, &configured_settings(7, 0, vec![])).outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        assess(&no_serial_inputs, &configured_settings(7, 1, vec![])).outcome,
        Outcome::Passed
    );

    // Unmatched computer without serial fails immediately even when excludedSerialNumbers is unset.
    let mut unmatched_no_serial = base_inputs(now);
    unmatched_no_serial.roster = Some(roster(
        Provider::JamfPro,
        true,
        vec![device(
            NO_SERIAL,
            None,
            Some("missing.corp.example"),
            Platform::Linux,
        )],
    ));
    let only_days_and_count = unset_settings()
        .with(
            rules::MAX_DAYS_SINCE_LAST_SEEN.key,
            SettingValue::Days { days: 7 },
        )
        .with(
            rules::MAX_COMPUTERS_WITHOUT_SERIAL.key,
            SettingValue::Count { count: 1 },
        );
    assert_eq!(
        assess(&unmatched_no_serial, &only_days_and_count).outcome,
        Outcome::Failed
    );

    // Duplicate hostname on Sophos side stays Ambiguous -> InsufficientEvidence.
    let mut dup_inputs = base_inputs(now);
    dup_inputs.roster = Some(roster(
        Provider::JamfPro,
        true,
        vec![device(
            COVERED,
            Some("SN-1"),
            Some("dup.corp.example"),
            Platform::Macos,
        )],
    ));
    dup_inputs.endpoints = vec![
        Endpoint {
            id: "ep-a".to_owned(),
            endpoint_type: Some("computer".to_owned()),
            hostname: Some("dup.corp.example".to_owned()),
            serial_number: None,
            os_is_server: Some(false),
            os_platform: Some("macOS".to_owned()),
            os_name: None,
            health_overall: Some("good".to_owned()),
            threats_status: None,
            services_status: None,
            last_seen_at: Some(now),
            tamper_protection_enabled: Some(true),
        },
        Endpoint {
            id: "ep-b".to_owned(),
            endpoint_type: Some("computer".to_owned()),
            hostname: Some("dup.corp.example".to_owned()),
            serial_number: None,
            os_is_server: Some(false),
            os_platform: Some("macOS".to_owned()),
            os_name: None,
            health_overall: Some("good".to_owned()),
            threats_status: None,
            services_status: None,
            last_seen_at: Some(now),
            tamper_protection_enabled: Some(true),
        },
    ];
    let dup_res = assess(&dup_inputs, &configured_settings(7, 0, vec![]));
    assert_eq!(dup_res.outcome, Outcome::InsufficientEvidence);
    assert_eq!(dup_res.computers[0].standing, Standing::Ambiguous);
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
async fn fake_sophos_pagination_role_errors_and_pii_stripping() {
    let server = FakeSophos::spawn().await;
    let (_dir, secret_path) = secret_file();
    let cfg = Config::fixture_with_backoff(
        "northwind",
        server.origin(),
        CLIENT_ID,
        secret_path,
        Duration::from_millis(1),
    );
    let now = Utc::now();
    let settings = configured_settings(7, 0, vec![]);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

    // 1. Multi-page pagination via pageFromKey/nextKey
    server.set_pages(
        ENDPOINTS_FIRST_PAGE,
        vec![super::test_support::Page::ok(endpoints_page(
            vec![endpoint(
                "ep-1",
                Some("mac-1.corp.example"),
                None,
                Some("good"),
                Some(now - ChronoDuration::hours(1)),
            )],
            1,
            2,
            2,
            Some("cursor-page-2"),
        ))],
    );
    server.set_pages(
        &endpoints_page_path(Some("cursor-page-2")),
        vec![super::test_support::Page::ok(endpoints_page(
            vec![endpoint(
                "ep-2",
                Some("win-2.corp.example"),
                Some("SN-WIN-2"),
                Some("good"),
                Some(now - ChronoDuration::hours(1)),
            )],
            2,
            2,
            2,
            None,
        ))],
    );
    let fleet = roster(
        Provider::JamfPro,
        true,
        vec![
            device(
                COVERED,
                Some("SN-1"),
                Some("mac-1.corp.example"),
                Platform::Macos,
            ),
            device(
                "dev-2",
                Some("SN-WIN-2"),
                Some("win-2.corp.example"),
                Platform::Windows,
            ),
        ],
    );
    let collected = observe(&cfg, Some(fleet.clone()), &settings, deadline).await;
    assert!(collected.failure.is_none());
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.assessment.covered, 2);
    let serialized = serde_json::to_string(&collected.receipt).unwrap();
    assert!(!serialized.contains(CLIENT_SECRET));
    assert!(!serialized.contains(ACCESS_TOKEN));
    assert!(!serialized.contains("Private User"));
    assert!(!serialized.contains("192.0.2.10"));

    // 2. Role denied (403 on endpoints) -> InsufficientEvidence + MissingPermission + Degraded
    server.set_pages(
        ENDPOINTS_FIRST_PAGE,
        vec![super::test_support::Page::status(StatusCode::FORBIDDEN)],
    );
    let collected_403 = observe(&cfg, Some(fleet.clone()), &settings, deadline).await;
    assert_eq!(
        collected_403.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected_403.receipt.assessment.coverage_reasons,
        vec![CoverageReason::MissingPermission]
    );
    assert_eq!(collected_403.health.state, HealthState::Degraded);
    assert_eq!(
        collected_403.receipt.inputs.missing_roles,
        vec![SERVICE_PRINCIPAL_READ_ONLY_ROLE.to_owned()]
    );

    // 3. Expired/removed API credentials (401 on token) -> TokenRefused + Revoked + InsufficientEvidence
    server.set_token_responses(vec![super::test_support::Page::json_status(
        StatusCode::UNAUTHORIZED,
        json!({"error": "invalid_client"}),
    )]);
    let collected_401 = observe(&cfg, Some(fleet.clone()), &settings, deadline).await;
    assert_eq!(collected_401.failure, Some(Failure::TokenRefused));
    assert_eq!(collected_401.health.state, HealthState::Revoked);
    assert_eq!(
        collected_401.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );

    // 4. SSRF / untrusted dataRegion in /whoami/v1 -> InvalidResponse
    server.set_token_responses(vec![]);
    server.set_whoami_responses(vec![super::test_support::Page::ok(whoami_body(
        TENANT_ID,
        "http://169.254.169.254",
    ))]);
    let collected_ssrf = observe(&cfg, Some(fleet.clone()), &settings, deadline).await;
    assert_eq!(
        collected_ssrf.receipt.inputs.endpoints_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(
        collected_ssrf.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );

    // 5. Non-tenant idType in /whoami/v1 -> RoleDenied
    server.set_whoami_responses(vec![super::test_support::Page::ok(json!({
        "id": TENANT_ID,
        "idType": "partner",
        "apiHosts": { "dataRegion": server.origin().to_string().trim_end_matches('/') }
    }))]);
    let collected_partner = observe(&cfg, Some(fleet), &settings, deadline).await;
    assert_eq!(
        collected_partner.receipt.inputs.endpoints_error,
        Some(SourceError::RoleDenied)
    );
    assert_eq!(
        collected_partner.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );

    // 6. Unreadable secret file -> SecretUnreadable + Revoked
    let (_empty_dir, empty_secret) = secret_file_with("   \n");
    let bad_cfg = Config::fixture("northwind", server.origin(), CLIENT_ID, empty_secret);
    let collected_bad_secret = observe(&bad_cfg, None, &settings, deadline).await;
    assert_eq!(
        collected_bad_secret.failure,
        Some(Failure::SecretUnreadable)
    );
    assert_eq!(collected_bad_secret.health.state, HealthState::Revoked);
}

#[tokio::test]
async fn rate_limited_endpoints_exhaust_retries_and_report_rate_limit() {
    let server = FakeSophos::spawn().await;
    let (_dir, secret_path) = secret_file();
    let cfg = Config::fixture_with_backoff(
        "northwind",
        server.origin(),
        CLIENT_ID,
        secret_path,
        Duration::from_millis(1),
    );
    server.set_pages(
        ENDPOINTS_FIRST_PAGE,
        vec![
            super::test_support::Page::status(StatusCode::TOO_MANY_REQUESTS)
                .header("Retry-After", "0"),
        ],
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let collected = observe(&cfg, None, &configured_settings(7, 0, vec![]), deadline).await;
    assert_eq!(
        collected.receipt.inputs.endpoints_error,
        Some(SourceError::RateLimited)
    );
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(collected.health.reason, Some(CoverageReason::RateLimit));
}

#[tokio::test]
async fn pagination_gap_on_truncated_items_or_repeated_cursor_fails_closed() {
    let server = FakeSophos::spawn().await;
    let (_dir, secret_path) = secret_file();
    let cfg = Config::fixture("northwind", server.origin(), CLIENT_ID, secret_path);
    let now = Utc::now();
    let settings = configured_settings(7, 0, vec![]);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let fleet = roster(
        Provider::JamfPro,
        true,
        vec![device(
            COVERED,
            Some("SN-1"),
            Some("mac-1.corp.example"),
            Platform::Macos,
        )],
    );

    // Truncated: pages.items says 2, nextKey is null, only 1 item returned -> PaginationGap
    server.set_pages(
        ENDPOINTS_FIRST_PAGE,
        vec![super::test_support::Page::ok(endpoints_page(
            vec![endpoint(
                "ep-1",
                Some("mac-1.corp.example"),
                None,
                Some("good"),
                Some(now),
            )],
            1,
            2,
            2,
            None,
        ))],
    );
    let truncated = observe(&cfg, Some(fleet.clone()), &settings, deadline).await;
    assert_eq!(
        truncated.receipt.inputs.endpoints_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        truncated.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );

    // Repeated cursor -> PaginationGap
    server.set_pages(
        ENDPOINTS_FIRST_PAGE,
        vec![super::test_support::Page::ok(endpoints_page(
            vec![endpoint(
                "ep-1",
                Some("mac-1.corp.example"),
                None,
                Some("good"),
                Some(now),
            )],
            1,
            2,
            2,
            Some("loop-cursor"),
        ))],
    );
    server.set_pages(
        &endpoints_page_path(Some("loop-cursor")),
        vec![super::test_support::Page::ok(endpoints_page(
            vec![endpoint(
                "ep-2",
                Some("mac-2.corp.example"),
                None,
                Some("good"),
                Some(now),
            )],
            2,
            2,
            2,
            Some("loop-cursor"),
        ))],
    );
    let looped = observe(&cfg, Some(fleet), &settings, deadline).await;
    assert_eq!(
        looped.receipt.inputs.endpoints_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        looped.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );
    assert!(SophosCentral::production().is_ok());
}

#[tokio::test]
async fn full_size_final_page_passes_with_page_total_on_first_page_only() {
    let server = FakeSophos::spawn().await;
    let (_dir, secret_path) = secret_file();
    let cfg = Config::fixture("northwind", server.origin(), CLIENT_ID, secret_path);
    let now = Utc::now();
    let settings = configured_settings(7, 0, vec![]);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);

    let healthy_endpoint = |id: &str, host: &str, serial: &str| {
        endpoint(id, Some(host), Some(serial), Some("good"), Some(now))
    };

    // 1. Two full-size pages (maxSize = 2, 4 total endpoints). Page 1 asks for pageTotal=true so
    //    FakeSophos includes pages.items=4 and pages.total=2; page 2 uses pageFromKey without
    //    pageTotal=true so FakeSophos omits pages.items and pages.total on the full final page.
    let two_page_fleet = roster(
        Provider::JamfPro,
        true,
        (1..=4)
            .map(|i| {
                device(
                    &format!("dev-{i}"),
                    Some(&format!("SN-{i}")),
                    Some(&format!("host-{i}.corp.example")),
                    Platform::Macos,
                )
            })
            .collect(),
    );
    server.set_pages(
        ENDPOINTS_FIRST_PAGE,
        vec![super::test_support::Page::ok(endpoints_page_with_max_size(
            vec![
                healthy_endpoint("ep-1", "host-1.corp.example", "SN-1"),
                healthy_endpoint("ep-2", "host-2.corp.example", "SN-2"),
            ],
            1,
            2,
            2,
            4,
            Some("full-page-2"),
        ))],
    );
    server.set_pages(
        &endpoints_page_path(Some("full-page-2")),
        vec![super::test_support::Page::ok(endpoints_page_with_max_size(
            vec![
                healthy_endpoint("ep-3", "host-3.corp.example", "SN-3"),
                healthy_endpoint("ep-4", "host-4.corp.example", "SN-4"),
            ],
            2,
            2,
            2,
            4,
            None,
        ))],
    );
    let two_page = observe(&cfg, Some(two_page_fleet.clone()), &settings, deadline).await;
    assert_eq!(two_page.receipt.inputs.endpoints_error, None);
    assert_eq!(two_page.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(two_page.receipt.assessment.covered, 4);
    assert_eq!(two_page.health.state, HealthState::Verified);
    let requests = server.requests();
    assert!(
        requests
            .iter()
            .any(|req| req == "GET /endpoint/v1/endpoints?pageSize=500&pageTotal=true"),
        "expected first page request to pass pageTotal=true: {requests:?}"
    );
    assert!(
        requests
            .iter()
            .any(|req| req == "GET /endpoint/v1/endpoints?pageSize=500&pageFromKey=full-page-2"),
        "expected cursor page request without redundant pageTotal=true: {requests:?}"
    );

    // 2. Single full-size page of 500 endpoints (exact multiple of MAX_PAGE_SIZE, nextKey = null)
    //    succeeds when pageTotal=true confirms all 500 items were returned.
    let full_500_devices = (0..500)
        .map(|i| {
            device(
                &format!("dev-500-{i:03}"),
                Some(&format!("SN-500-{i:03}")),
                Some(&format!("h500-{i:03}.corp.example")),
                Platform::Macos,
            )
        })
        .collect();
    let full_500_endpoints = (0..500)
        .map(|i| {
            healthy_endpoint(
                &format!("ep-500-{i:03}"),
                &format!("h500-{i:03}.corp.example"),
                &format!("SN-500-{i:03}"),
            )
        })
        .collect();
    server.set_pages(
        ENDPOINTS_FIRST_PAGE,
        vec![super::test_support::Page::ok(endpoints_page(
            full_500_endpoints,
            1,
            1,
            500,
            None,
        ))],
    );
    let full_500 = observe(
        &cfg,
        Some(roster(Provider::JamfPro, true, full_500_devices)),
        &settings,
        deadline,
    )
    .await;
    assert_eq!(full_500.receipt.inputs.endpoints_error, None);
    assert_eq!(full_500.receipt.assessment.outcome, Outcome::Passed);
    assert_eq!(full_500.receipt.assessment.covered, 500);

    // 3. Genuine truncation on page 2 (page 1 promised 5 items / 3 pages, page 2 returns 2 items
    //    with nextKey=null and omitted page totals) still fails closed with PaginationGap.
    server.set_pages(
        ENDPOINTS_FIRST_PAGE,
        vec![super::test_support::Page::ok(endpoints_page_with_max_size(
            vec![
                healthy_endpoint("ep-1", "host-1.corp.example", "SN-1"),
                healthy_endpoint("ep-2", "host-2.corp.example", "SN-2"),
            ],
            1,
            2,
            3,
            5,
            Some("trunc-page-2"),
        ))],
    );
    server.set_pages(
        &endpoints_page_path(Some("trunc-page-2")),
        vec![super::test_support::Page::ok(endpoints_page_with_max_size(
            vec![
                healthy_endpoint("ep-3", "host-3.corp.example", "SN-3"),
                healthy_endpoint("ep-4", "host-4.corp.example", "SN-4"),
            ],
            2,
            2,
            3,
            5,
            None,
        ))],
    );
    let trunc_page2 = observe(&cfg, Some(two_page_fleet.clone()), &settings, deadline).await;
    assert_eq!(
        trunc_page2.receipt.inputs.endpoints_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        trunc_page2.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
    );

    // 4. Full-size page with server omitting totals even when pageTotal=true was sent still fails
    //    closed with PaginationGap.
    server.set_pages(
        ENDPOINTS_FIRST_PAGE,
        vec![super::test_support::Page::ok(json!({
            "items": [
                healthy_endpoint("ep-1", "host-1.corp.example", "SN-1"),
                healthy_endpoint("ep-2", "host-2.corp.example", "SN-2"),
            ],
            "pages": {
                "current": 1,
                "size": 2,
                "maxSize": 2,
                "nextKey": null
            }
        }))],
    );
    let untotaled = observe(&cfg, Some(two_page_fleet), &settings, deadline).await;
    assert_eq!(
        untotaled.receipt.inputs.endpoints_error,
        Some(SourceError::PaginationGap)
    );
    assert_eq!(
        untotaled.receipt.assessment.outcome,
        Outcome::InsufficientEvidence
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
