use std::{collections::HashMap, time::Duration};

use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use open_compliance_core::access::AccessPolicy;
use reqwest::header::{HeaderMap, HeaderValue};
use tokio::time::Instant;
use url::Url;

use super::{
    Config, Failure, PASSWORD_FILE, PERM_READER_API, PLATFORM, QualysDetectionStatus,
    QualysDetectionType, QualysPlatform, QualysSeverity, QualysVmdrParameters, SourceError,
    USERNAME_FILE, WORKSPACE,
    client::{BasicCredentials, HOST_LIST_PATH, QualysClient, ratelimit_reset, retry_after},
    is_official_origin, observe,
    test_support::{
        DetectionSpec, FakeQualysVmdr, HOST_PAGE2_ID, HOST_WEB_ID, HostSpec, PASSWORD, Page,
        UNKNOWN_XML_SENTINEL, USERNAME, credential_files, credential_files_with,
        detection_host_xml, detection_list_xml, detection_xml, host_list_xml, host_xml,
    },
};
use crate::{
    connector_contract::{CoverageReason, health::HealthState},
    http_support::rate_limit_wait,
};

fn prod_policy() -> AccessPolicy {
    AccessPolicy::new("https://compliance.example", false, false).unwrap()
}

fn demo_policy() -> AccessPolicy {
    AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap()
}

fn approval_example_policy() -> AccessPolicy {
    let mut policy = prod_policy();
    policy.approval_example = true;
    policy
}

fn map_lookup(entries: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
    let map: HashMap<String, String> = entries
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect();
    move |key| map.get(key).cloned()
}

fn long_deadline() -> Instant {
    Instant::now() + Duration::from_secs(10)
}

#[test]
fn config_returns_none_when_all_settings_unset() {
    let loaded = Config::from_settings(&prod_policy(), true, |_| None).unwrap();
    assert!(loaded.is_none());
}

#[test]
fn config_rejects_public_demo_approval_example_and_missing_shared_oidc() {
    let settings = map_lookup(&[
        (WORKSPACE, "northwind"),
        (PLATFORM, "US1"),
        (USERNAME_FILE, "/run/secrets/qualys_user"),
        (PASSWORD_FILE, "/run/secrets/qualys_pass"),
    ]);

    let demo_err = Config::from_settings(&demo_policy(), true, &settings).unwrap_err();
    assert!(demo_err.to_string().contains("public demo"));

    let example_err =
        Config::from_settings(&approval_example_policy(), true, &settings).unwrap_err();
    assert!(example_err.to_string().contains("approval example"));

    let oidc_err = Config::from_settings(&prod_policy(), false, &settings).unwrap_err();
    assert!(oidc_err.to_string().contains("shared OIDC"));
}

#[test]
fn config_validates_all_13_platforms_and_rejects_invalid_settings() {
    let expected_origins = [
        ("US1", "https://qualysapi.qualys.com"),
        ("US2", "https://qualysapi.qg2.apps.qualys.com"),
        ("US3", "https://qualysapi.qg3.apps.qualys.com"),
        ("US4", "https://qualysapi.qg4.apps.qualys.com"),
        ("EU1", "https://qualysapi.qualys.eu"),
        ("EU2", "https://qualysapi.qg2.apps.qualys.eu"),
        ("EU3", "https://qualysapi.qg3.apps.qualys.it"),
        ("IN1", "https://qualysapi.qg1.apps.qualys.in"),
        ("CA1", "https://qualysapi.qg1.apps.qualys.ca"),
        ("AE1", "https://qualysapi.qg1.apps.qualys.ae"),
        ("UK1", "https://qualysapi.qg1.apps.qualys.co.uk"),
        ("AU1", "https://qualysapi.qg1.apps.qualys.com.au"),
        ("KSA1", "https://qualysapi.qg1.apps.qualys.sa"),
    ];
    assert_eq!(QualysPlatform::ALL.len(), expected_origins.len());

    for (code, expected_url) in expected_origins {
        let lower = format!("  {}  ", code.to_ascii_lowercase());
        let parsed = QualysPlatform::parse(&lower).unwrap();
        assert_eq!(parsed.as_str(), code);
        assert_eq!(parsed.api_base_url(), expected_url);
        assert!(is_official_origin(&parsed.api_origin()));

        let config = Config::from_settings(
            &prod_policy(),
            true,
            map_lookup(&[
                (WORKSPACE, "northwind"),
                (PLATFORM, &lower),
                (USERNAME_FILE, "/run/secrets/qualys_user"),
                (PASSWORD_FILE, "/run/secrets/qualys_pass"),
            ]),
        )
        .unwrap()
        .unwrap();
        assert_eq!(config.workspace(), "northwind");
        assert_eq!(config.platform(), parsed);
        assert_eq!(config.scope_id(), code);
        assert_eq!(config.username_file(), "/run/secrets/qualys_user");
        assert_eq!(config.password_file(), "/run/secrets/qualys_pass");
    }

    for (label, entries, expected_prefix) in [
        (
            "demo workspace",
            vec![
                (WORKSPACE, "demo"),
                (PLATFORM, "US1"),
                (USERNAME_FILE, "/run/secrets/user"),
                (PASSWORD_FILE, "/run/secrets/pass"),
            ],
            WORKSPACE,
        ),
        (
            "unknown platform",
            vec![
                (WORKSPACE, "northwind"),
                (PLATFORM, "JP1"),
                (USERNAME_FILE, "/run/secrets/user"),
                (PASSWORD_FILE, "/run/secrets/pass"),
            ],
            PLATFORM,
        ),
        (
            "blank username file",
            vec![
                (WORKSPACE, "northwind"),
                (PLATFORM, "US1"),
                (USERNAME_FILE, "   "),
                (PASSWORD_FILE, "/run/secrets/pass"),
            ],
            USERNAME_FILE,
        ),
        (
            "missing password file",
            vec![
                (WORKSPACE, "northwind"),
                (PLATFORM, "US1"),
                (USERNAME_FILE, "/run/secrets/user"),
            ],
            PASSWORD_FILE,
        ),
    ] {
        let err = Config::from_settings(&prod_policy(), true, map_lookup(&entries)).unwrap_err();
        assert!(
            err.to_string().starts_with(expected_prefix),
            "{label}: expected error starting with {expected_prefix}, got {err}"
        );
    }
}

#[test]
fn config_debug_redacts_secret_files_and_origin_validation_rejects_untrusted_urls() {
    let config = Config::from_settings(
        &prod_policy(),
        true,
        map_lookup(&[
            (WORKSPACE, "northwind"),
            (PLATFORM, "EU2"),
            (USERNAME_FILE, "/run/secrets/super-private-qualys-user"),
            (PASSWORD_FILE, "/run/secrets/super-private-qualys-pass"),
        ]),
    )
    .unwrap()
    .unwrap();
    let debug = format!("{config:?}");
    assert!(debug.contains("northwind"));
    assert!(debug.contains("Eu2"));
    assert!(!debug.contains("super-private-qualys-user"));
    assert!(!debug.contains("super-private-qualys-pass"));

    for bad in [
        "http://qualysapi.qualys.com",
        "https://evil.example",
        "https://qualysapi.qualys.com:8443",
        "https://user:pass@qualysapi.qualys.com",
        "https://qualysapi.qualys.com/api",
        "https://qualysapi.qualys.com/?foo=bar",
    ] {
        let url = Url::parse(bad).unwrap();
        assert!(!is_official_origin(&url), "should reject {bad}");
        assert!(QualysClient::new(url).is_err());
    }
}

#[test]
fn basic_credentials_validates_encodes_and_redacts_debug() {
    let creds = BasicCredentials::new("  reader_user  ", "my pass:with:colons!").unwrap();
    let debug = format!("{creds:?}");
    assert!(!debug.contains("reader_user"));
    assert!(!debug.contains("my pass"));

    assert!(BasicCredentials::new("", "pass").is_none());
    assert!(BasicCredentials::new("bad:user", "pass").is_none());
    assert!(BasicCredentials::new("bad\nuser", "pass").is_none());
    assert!(BasicCredentials::new("bad\0user", "pass").is_none());
    assert!(BasicCredentials::new("user", "").is_none());
    assert!(BasicCredentials::new("user", "bad\npass").is_none());
    assert!(BasicCredentials::new("user", "bad\0pass").is_none());
}

#[test]
fn resolve_next_url_enforces_same_origin_and_exact_path() {
    let client = QualysClient::new(QualysPlatform::Us1.api_origin()).unwrap();
    let valid = client
        .resolve_next_url(
            HOST_LIST_PATH,
            "https://qualysapi.qualys.com/api/2.0/fo/asset/host/?action=list&id_min=2000",
        )
        .unwrap();
    assert_eq!(valid.path(), HOST_LIST_PATH);

    for bad in [
        "https://evil.example/api/2.0/fo/asset/host/?id_min=2000",
        "http://qualysapi.qualys.com/api/2.0/fo/asset/host/?id_min=2000",
        "https://qualysapi.qualys.com:8443/api/2.0/fo/asset/host/?id_min=2000",
        "https://qualysapi.qualys.com/api/2.0/fo/asset/host/vm/detection/?id_min=2000",
        "https://qualysapi.qualys.com/api/2.0/fo/asset/host/../scan/?id_min=2000",
        "https://qualysapi.qualys.com/api/2.0/fo/asset/host/%2e%2e/scan/",
        "//evil.example/api/2.0/fo/asset/host/",
        "https://user@qualysapi.qualys.com/api/2.0/fo/asset/host/",
        "relative-no-slash",
        "",
    ] {
        assert_eq!(
            client.resolve_next_url(HOST_LIST_PATH, bad),
            Err(SourceError::InvalidResponse),
            "should reject pagination URL {bad}"
        );
    }
}

#[test]
fn rate_limit_helpers_parse_retry_after_and_reset() {
    let now = Utc.with_ymd_and_hms(2026, 12, 10, 12, 0, 0).unwrap();
    assert_eq!(retry_after("15", now), Some(Duration::from_secs(15)));
    assert_eq!(
        ratelimit_reset("42", now.timestamp()),
        Some(Duration::from_secs(42))
    );
    let mut headers = HeaderMap::new();
    headers.insert("x-ratelimit-reset", HeaderValue::from_static("10"));
    assert_eq!(
        rate_limit_wait(&headers, now),
        Some(Duration::from_secs(10))
    );
}

#[tokio::test]
async fn client_follows_1980_pagination_and_strips_raw_results_sentinel() {
    let fake = FakeQualysVmdr::start().await;
    fake.paginated_1980();
    let (_dir, user_path, pass_path) = credential_files();
    let config = Config::with_origin_for_test(
        "northwind",
        QualysPlatform::Us1,
        fake.origin.clone(),
        user_path,
        pass_path,
    );

    let observed = observe(&config, QualysVmdrParameters::default(), long_deadline()).await;
    assert_eq!(observed.failure, None);
    assert_eq!(observed.health.state, HealthState::Verified);
    assert_eq!(observed.inputs.hosts.len(), 2);
    assert_eq!(observed.inputs.detections.len(), 2);
    assert!(observed.inputs.hosts.iter().any(|h| h.id == HOST_WEB_ID));
    assert!(observed.inputs.hosts.iter().any(|h| h.id == HOST_PAGE2_ID));

    let serialized = serde_json::to_string(&observed.inputs).unwrap();
    assert!(!serialized.contains(UNKNOWN_XML_SENTINEL));
    assert!(!serialized.contains(USERNAME));
    assert!(!serialized.contains(PASSWORD));

    let reqs = fake.requests();
    assert!(reqs.iter().all(|(method, _)| method == "GET"));
    assert_eq!(reqs.len(), 4);
}

#[tokio::test]
async fn client_rejects_cross_origin_looping_and_page_cap_1980_pagination() {
    let fake = FakeQualysVmdr::start().await;
    fake.cross_origin_1980();
    let (_dir, user_path, pass_path) = credential_files();
    let config = Config::with_origin_for_test(
        "northwind",
        QualysPlatform::Us1,
        fake.origin.clone(),
        user_path.clone(),
        pass_path.clone(),
    );
    let observed = observe(&config, QualysVmdrParameters::default(), long_deadline()).await;
    assert_eq!(
        observed.inputs.hosts_error,
        Some(SourceError::InvalidResponse)
    );
    assert_eq!(observed.health.state, HealthState::Degraded);

    // Looping pagination back to exact page 1 URL -> PaginationGap.
    let now = Utc::now();
    let loop_url = format!(
        "{}api/2.0/fo/asset/host/?action=list&truncation_limit=1000&details=Basic",
        fake.origin
    );
    fake.clear_routes();
    fake.set_hosts(vec![Page::xml(host_list_xml(
        &[host_xml(&HostSpec {
            id: HOST_WEB_ID,
            ip: "10.10.1.11",
            dns: Some("prod-web-01.corp.example"),
            netbios: None,
            os: None,
            tracking_method: "IP",
            last_vm_scanned: Some(now - ChronoDuration::hours(2)),
            last_vm_auth_scanned: None,
        })],
        Some(&loop_url),
    ))]);
    fake.set_detections(vec![Page::xml(detection_list_xml(&[], None))]);
    let looped = observe(&config, QualysVmdrParameters::default(), long_deadline()).await;
    assert_eq!(looped.inputs.hosts_error, Some(SourceError::PaginationGap));

    // Max-pages ceiling -> PaginationGap.
    fake.paginated_1980();
    let capped_client = QualysClient::new_for_test(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1))
        .with_max_pages(1);
    let capped_config = Config::with_client_for_test(
        "northwind",
        QualysPlatform::Us1,
        user_path,
        pass_path,
        capped_client,
    );
    let capped = observe(
        &capped_config,
        QualysVmdrParameters::default(),
        long_deadline(),
    )
    .await;
    assert_eq!(capped.inputs.hosts_error, Some(SourceError::PaginationGap));
    assert_eq!(
        capped.inputs.detections_error,
        Some(SourceError::PaginationGap)
    );
}

#[tokio::test]
async fn client_classifies_auth_auditor_rate_limit_xxe_malformed_and_oversized() {
    let fake = FakeQualysVmdr::start().await;
    let (_dir, user_path, pass_path) = credential_files();
    let config = Config::with_origin_for_test(
        "northwind",
        QualysPlatform::Us1,
        fake.origin.clone(),
        user_path.clone(),
        pass_path.clone(),
    );

    // 401 Authentication -> CredentialsRefused + Revoked + short-circuit detections.
    fake.auth_refused_401();
    fake.clear_requests();
    let obs_401 = observe(&config, QualysVmdrParameters::default(), long_deadline()).await;
    assert_eq!(obs_401.failure, Some(Failure::CredentialsRefused));
    assert_eq!(obs_401.health.state, HealthState::Revoked);
    assert_eq!(
        obs_401.inputs.hosts_error,
        Some(SourceError::Authentication)
    );
    assert_eq!(
        obs_401.inputs.detections_error,
        Some(SourceError::Authentication)
    );
    assert_eq!(fake.requests().len(), 1);

    // XML 1901 Auditor refusal -> PermissionDenied + MissingPermission + Reader label.
    fake.auditor_role_xml_1901();
    let obs_1901 = observe(&config, QualysVmdrParameters::default(), long_deadline()).await;
    assert_eq!(
        obs_1901.inputs.hosts_error,
        Some(SourceError::PermissionDenied)
    );
    assert_eq!(
        obs_1901.inputs.detections_error,
        Some(SourceError::PermissionDenied)
    );
    assert_eq!(obs_1901.inputs.missing_permissions, vec![PERM_READER_API]);
    assert_eq!(obs_1901.health.state, HealthState::Degraded);
    assert_eq!(
        obs_1901.health.reason,
        Some(CoverageReason::MissingPermission)
    );

    // HTTP 403 -> PermissionDenied.
    fake.auditor_role_http_403();
    let obs_403 = observe(&config, QualysVmdrParameters::default(), long_deadline()).await;
    assert_eq!(
        obs_403.inputs.hosts_error,
        Some(SourceError::PermissionDenied)
    );

    // HTTP 429 exhausted -> RateLimited.
    fake.rate_limited_429();
    let obs_429 = observe(&config, QualysVmdrParameters::default(), long_deadline()).await;
    assert_eq!(obs_429.inputs.hosts_error, Some(SourceError::RateLimited));
    assert_eq!(obs_429.health.reason, Some(CoverageReason::RateLimit));

    // XXE <!DOCTYPE payload -> Unavailable.
    fake.xxe_doctype_payload();
    let obs_xxe = observe(&config, QualysVmdrParameters::default(), long_deadline()).await;
    assert_eq!(obs_xxe.inputs.hosts_error, Some(SourceError::Unavailable));
    assert_eq!(obs_xxe.failure, Some(Failure::Unavailable));

    // Malformed XML -> Unavailable.
    fake.malformed_xml_payload();
    let obs_bad = observe(&config, QualysVmdrParameters::default(), long_deadline()).await;
    assert_eq!(obs_bad.inputs.hosts_error, Some(SourceError::Unavailable));

    // Oversized body -> ResponseTooLarge.
    fake.scanned_and_clean();
    let small_client = QualysClient::new_for_test(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1))
        .with_max_response_body_bytes(32);
    let small_config = Config::with_client_for_test(
        "northwind",
        QualysPlatform::Us1,
        user_path,
        pass_path,
        small_client,
    );
    let obs_big = observe(
        &small_config,
        QualysVmdrParameters::default(),
        long_deadline(),
    )
    .await;
    assert_eq!(
        obs_big.inputs.hosts_error,
        Some(SourceError::ResponseTooLarge)
    );

    // Missing / invalid secret file -> SecretUnreadable.
    let (_bad_dir, bad_user, bad_pass) = credential_files_with("bad:user", "pass");
    let bad_cfg = Config::with_origin_for_test(
        "northwind",
        QualysPlatform::Us1,
        fake.origin.clone(),
        bad_user,
        bad_pass,
    );
    let obs_secret = observe(&bad_cfg, QualysVmdrParameters::default(), long_deadline()).await;
    assert_eq!(obs_secret.failure, Some(Failure::SecretUnreadable));
    assert_eq!(
        obs_secret.inputs.hosts_error,
        Some(SourceError::SecretUnreadable)
    );
}

#[tokio::test]
async fn client_merges_latest_scan_timestamp_and_maps_qds_severity_and_reopened() {
    let fake = FakeQualysVmdr::start().await;
    fake.clear_routes();
    let older = Utc.with_ymd_and_hms(2026, 11, 1, 10, 0, 0).unwrap();
    let newer = Utc.with_ymd_and_hms(2026, 12, 9, 15, 30, 0).unwrap();

    fake.set_hosts(vec![Page::xml(host_list_xml(
        &[host_xml(&HostSpec {
            id: HOST_WEB_ID,
            ip: "10.10.1.11",
            dns: Some("prod-web-01.corp.example"),
            netbios: None,
            os: Some("Ubuntu 24.04"),
            tracking_method: "QAGENT",
            last_vm_scanned: Some(older),
            last_vm_auth_scanned: None,
        })],
        None,
    ))]);

    let dets = vec![
        // QDS 90 -> Critical even if SEVERITY is 3.
        detection_xml(&DetectionSpec {
            unique_vuln_id: Some("1"),
            qid: "1001",
            detection_type: "Confirmed",
            severity: 3,
            qds: Some(90),
            status: "Reopened",
            first_found: Some(older),
            last_found: Some(newer),
            last_fixed: None,
            port: Some(443),
            protocol: Some("TCP"),
            is_ignored: false,
            is_disabled: false,
        }),
        // No QDS, SEVERITY 4 -> High; status Re-Opened.
        detection_xml(&DetectionSpec {
            unique_vuln_id: Some("2"),
            qid: "1002",
            detection_type: "Potential",
            severity: 4,
            qds: None,
            status: "Re-Opened",
            first_found: Some(older),
            last_found: Some(newer),
            last_fixed: None,
            port: None,
            protocol: None,
            is_ignored: true,
            is_disabled: true,
        }),
        // Information Gathered -> skipped.
        detection_xml(&DetectionSpec {
            unique_vuln_id: Some("3"),
            qid: "1003",
            detection_type: "Information Gathered",
            severity: 5,
            qds: Some(99),
            status: "Active",
            first_found: Some(older),
            last_found: Some(newer),
            last_fixed: None,
            port: None,
            protocol: None,
            is_ignored: false,
            is_disabled: false,
        }),
    ];
    fake.set_detections(vec![Page::xml(detection_list_xml(
        &[detection_host_xml(
            HOST_WEB_ID,
            "10.10.1.11",
            Some("prod-web-01.corp.example"),
            Some(newer),
            &dets,
        )],
        None,
    ))]);

    let (_dir, user_path, pass_path) = credential_files();
    let config = Config::with_origin_for_test(
        "northwind",
        QualysPlatform::Us1,
        fake.origin.clone(),
        user_path,
        pass_path,
    );
    let observed = observe(&config, QualysVmdrParameters::default(), long_deadline()).await;
    assert_eq!(observed.inputs.hosts.len(), 1);
    assert_eq!(observed.inputs.hosts[0].last_scan_at, Some(newer));
    assert_eq!(observed.inputs.detections.len(), 2);

    let d1 = &observed.inputs.detections[0];
    assert_eq!(d1.severity, QualysSeverity::Critical);
    assert_eq!(d1.status, QualysDetectionStatus::Reopened);
    assert_eq!(d1.detection_type, QualysDetectionType::Confirmed);
    assert_eq!(d1.protocol.as_deref(), Some("tcp"));

    let d2 = &observed.inputs.detections[1];
    assert_eq!(d2.severity, QualysSeverity::High);
    assert_eq!(d2.status, QualysDetectionStatus::Reopened);
    assert_eq!(d2.detection_type, QualysDetectionType::Potential);
    assert!(d2.is_ignored);
    assert!(d2.is_disabled);
}
