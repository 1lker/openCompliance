//! Unit tests for Tenable VM configuration, credential handling, timestamp parsing, export UUID
//! validation, async export polling, chunk pagination, deduplication, and HTTP error handling.

use std::{collections::HashMap, path::PathBuf, time::Duration};

use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, TimeZone, Utc};
use open_compliance_core::access::AccessPolicy;
use serde_json::json;
use tokio::time::Instant;
use url::Url;

use super::{
    ACCESS_KEY_FILE, Config, DEPLOYMENT, Deployment, EXTERNAL_KEY_MAX, Failure,
    PERM_ASSETS_AND_VULNS, PERM_SCANS_VIEW, SECRET_KEY_FILE, SourceError, TenableFinding,
    TenableFindingState, TenableSeverity, TenableVmParameters, WORKSPACE, cap_external_key,
    client::{
        ApiKeys, TenableVmClient, deduplicate_findings, is_safe_export_uuid,
        parse_tenable_timestamp,
    },
    finding_external_key, is_official_origin, observe,
    rules::{Outcome, assess_scanned, assess_sla, scan_complete_for_feed},
    test_support::{
        ACCESS_KEY, ASSET_CONTAINER_UUID, ASSET_WEB_UUID, ASSETS_EXPORT_UUID, FakeTenableVm,
        PLUGIN_OPENSSL_CRIT, Page, RAW_PLUGIN_OUTPUT_SENTINEL, SECRET_KEY, UNKNOWN_SECRET_SENTINEL,
        VULNS_EXPORT_UUID, VulnSpec, key_files, key_files_with, vuln_json,
    },
};
use crate::connector_contract::{CoverageReason, health::HealthState};

fn prod_policy() -> AccessPolicy {
    AccessPolicy::new("https://compliance.example", false, false).unwrap()
}

fn demo_policy() -> AccessPolicy {
    AccessPolicy::new("http://127.0.0.1:3000", true, true).unwrap()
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
fn config_rejects_public_demo_and_missing_shared_oidc() {
    let settings = map_lookup(&[
        (WORKSPACE, "northwind"),
        (ACCESS_KEY_FILE, "/run/secrets/tenable_access"),
        (SECRET_KEY_FILE, "/run/secrets/tenable_secret"),
    ]);

    let demo_err = Config::from_settings(&demo_policy(), true, &settings).unwrap_err();
    assert!(demo_err.to_string().contains("public demo"));

    let oidc_err = Config::from_settings(&prod_policy(), false, &settings).unwrap_err();
    assert!(oidc_err.to_string().contains("shared OIDC"));
}

#[test]
fn config_validates_workspace_key_files_and_deployment() {
    // Default deployment is `cloud`.
    let default_cloud = Config::from_settings(
        &prod_policy(),
        true,
        map_lookup(&[
            (WORKSPACE, "northwind"),
            (ACCESS_KEY_FILE, " /run/secrets/tenable_access "),
            (SECRET_KEY_FILE, " /run/secrets/tenable_secret "),
        ]),
    )
    .unwrap()
    .unwrap();
    assert_eq!(default_cloud.workspace(), "northwind");
    assert_eq!(default_cloud.deployment(), Deployment::Cloud);
    assert_eq!(default_cloud.scope_id(), "cloud");
    assert_eq!(
        default_cloud.access_key_file(),
        "/run/secrets/tenable_access"
    );
    assert_eq!(
        default_cloud.secret_key_file(),
        "/run/secrets/tenable_secret"
    );

    // Case-insensitive `fedcloud` deployment.
    let fedcloud = Config::from_settings(
        &prod_policy(),
        true,
        map_lookup(&[
            (WORKSPACE, "northwind"),
            (ACCESS_KEY_FILE, "/run/secrets/tenable_access"),
            (SECRET_KEY_FILE, "/run/secrets/tenable_secret"),
            (DEPLOYMENT, "  FedCloud "),
        ]),
    )
    .unwrap()
    .unwrap();
    assert_eq!(fedcloud.deployment(), Deployment::Fedcloud);
    assert_eq!(fedcloud.scope_id(), "fedcloud");

    // Rejects demo workspace, missing workspace, missing/blank key files, invalid deployment.
    for (label, entries, expected_prefix) in [
        (
            "demo workspace",
            vec![
                (WORKSPACE, "demo"),
                (ACCESS_KEY_FILE, "/run/secrets/a"),
                (SECRET_KEY_FILE, "/run/secrets/s"),
            ],
            WORKSPACE,
        ),
        (
            "missing workspace",
            vec![
                (ACCESS_KEY_FILE, "/run/secrets/a"),
                (SECRET_KEY_FILE, "/run/secrets/s"),
            ],
            WORKSPACE,
        ),
        (
            "blank access key file",
            vec![
                (WORKSPACE, "northwind"),
                (ACCESS_KEY_FILE, "   "),
                (SECRET_KEY_FILE, "/run/secrets/s"),
            ],
            ACCESS_KEY_FILE,
        ),
        (
            "missing secret key file",
            vec![
                (WORKSPACE, "northwind"),
                (ACCESS_KEY_FILE, "/run/secrets/a"),
            ],
            SECRET_KEY_FILE,
        ),
        (
            "unknown deployment",
            vec![
                (WORKSPACE, "northwind"),
                (ACCESS_KEY_FILE, "/run/secrets/a"),
                (SECRET_KEY_FILE, "/run/secrets/s"),
                (DEPLOYMENT, "evil.example.com"),
            ],
            DEPLOYMENT,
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
fn config_debug_redacts_key_paths_and_official_origin_enforces_allowlist() {
    let config = Config::from_settings(
        &prod_policy(),
        true,
        map_lookup(&[
            (WORKSPACE, "northwind"),
            (ACCESS_KEY_FILE, "/run/secrets/private-tenable-access-path"),
            (SECRET_KEY_FILE, "/run/secrets/private-tenable-secret-path"),
            (DEPLOYMENT, "fedcloud"),
        ]),
    )
    .unwrap()
    .unwrap();
    let debug = format!("{config:?}");
    assert!(debug.contains("northwind"));
    assert!(debug.contains("Fedcloud"));
    assert!(!debug.contains("private-tenable-access-path"));
    assert!(!debug.contains("private-tenable-secret-path"));

    assert!(is_official_origin(
        &Url::parse("https://cloud.tenable.com").unwrap()
    ));
    assert!(is_official_origin(
        &Url::parse("https://fedcloud.tenable.com/").unwrap()
    ));
    for bad in [
        "http://cloud.tenable.com",
        "https://cloud.tenable.com:8443",
        "https://user:pass@cloud.tenable.com",
        "https://cloud.tenable.com/extra",
        "https://cloud.tenable.com/?x=1",
        "https://evil.tenable.com",
        "https://169.254.169.254",
    ] {
        let url = Url::parse(bad).unwrap();
        assert!(!is_official_origin(&url), "must reject {bad}");
        assert_eq!(
            TenableVmClient::new(url).unwrap_err(),
            SourceError::InvalidResponse
        );
    }
}

#[test]
fn api_keys_validate_redact_mark_sensitive_and_reject_delimiter_injection() {
    let keys = ApiKeys::new("  my-access-key  ", "  my-secret-key  ").unwrap();
    let debug = format!("{keys:?}");
    assert!(!debug.contains("my-access-key"));
    assert!(!debug.contains("my-secret-key"));
    let header_value = keys.header_value().unwrap();
    assert!(header_value.is_sensitive());
    assert_eq!(
        header_value.to_str().unwrap(),
        "accessKey=my-access-key; secretKey=my-secret-key"
    );

    assert!(ApiKeys::parse_part("valid-key-123").is_some());
    for invalid in ["", "   ", "has;semicolon", "has space", "line\nbreak", "é"] {
        assert!(ApiKeys::parse_part(invalid).is_none());
        assert!(ApiKeys::new(invalid, "valid").is_none());
        assert!(ApiKeys::new("valid", invalid).is_none());
    }
}

#[test]
fn export_uuid_validation_blocks_path_traversal() {
    assert!(is_safe_export_uuid(ASSETS_EXPORT_UUID));
    assert!(is_safe_export_uuid("abc-123-XYZ"));
    for bad in [
        "",
        "..",
        "../admin",
        "abc/def",
        "abc\\def",
        "abc?foo=bar",
        "abc#frag",
        "abc%2fdef",
        "abc def",
    ] {
        assert!(!is_safe_export_uuid(bad), "must reject {bad}");
    }
}

#[test]
fn timestamp_parser_handles_rfc3339_unix_and_tenable_compact_formats() {
    assert_eq!(parse_tenable_timestamp(&json!(null)).unwrap(), None);
    assert_eq!(parse_tenable_timestamp(&json!("")).unwrap(), None);
    assert_eq!(parse_tenable_timestamp(&json!(0)).unwrap(), None);

    let expected = Utc.with_ymd_and_hms(2026, 12, 10, 14, 30, 0).unwrap();
    assert_eq!(
        parse_tenable_timestamp(&json!("2026-12-10T14:30:00Z")).unwrap(),
        Some(expected)
    );
    assert_eq!(
        parse_tenable_timestamp(&json!(expected.timestamp())).unwrap(),
        Some(expected)
    );
    assert_eq!(
        parse_tenable_timestamp(&json!(expected.timestamp_millis())).unwrap(),
        Some(expected)
    );
    assert_eq!(
        parse_tenable_timestamp(&json!("20261210T143000")).unwrap(),
        Some(expected)
    );
    assert_eq!(
        parse_tenable_timestamp(&json!("2026-12-10 14:30:00")).unwrap(),
        Some(expected)
    );
    assert_eq!(
        parse_tenable_timestamp(&json!("not-a-date")).unwrap_err(),
        SourceError::InvalidResponse
    );
    assert_eq!(
        parse_tenable_timestamp(&json!(-5)).unwrap_err(),
        SourceError::InvalidResponse
    );
}

#[test]
fn external_key_is_deterministically_capped_with_deployment_prefix() {
    let long_uuid = "a".repeat(200);
    let finding = TenableFinding {
        asset_uuid: long_uuid,
        asset_name: "host.example".to_owned(),
        asset_identifiers: vec!["host.example".to_owned()],
        plugin_id: 12345,
        plugin_name: "Test".to_owned(),
        synopsis: None,
        cves: Vec::new(),
        severity: TenableSeverity::Critical,
        state: TenableFindingState::Open,
        first_found: None,
        last_found: None,
        last_fixed: None,
        port: Some(443),
        protocol: Some("tcp".to_owned()),
        cvss3_score_tenths: None,
        cvss3_vector: None,
        vpr_score_tenths: None,
    };
    let key1 = finding_external_key(Deployment::Cloud, &finding);
    let key2 = finding_external_key(Deployment::Cloud, &finding);
    assert_eq!(key1, key2);
    assert!(key1.len() <= EXTERNAL_KEY_MAX);
    assert!(key1.starts_with("tenable_vm:cloud:"));

    let short = cap_external_key("tenable_vm:fedcloud:u1:99:443/tcp");
    assert_eq!(short, "tenable_vm:fedcloud:u1:99:443/tcp");
}

#[test]
fn deduplicate_open_findings_keeps_earliest_first_found_and_highest_severity() {
    let earlier = Utc.with_ymd_and_hms(2026, 11, 1, 0, 0, 0).unwrap();
    let later = Utc.with_ymd_and_hms(2026, 12, 1, 0, 0, 0).unwrap();
    let make = |severity, first_found, state, cve: &str| TenableFinding {
        asset_uuid: ASSET_WEB_UUID.to_owned(),
        asset_name: "prod-web-01.corp.example".to_owned(),
        asset_identifiers: vec![ASSET_WEB_UUID.to_owned()],
        plugin_id: PLUGIN_OPENSSL_CRIT,
        plugin_name: "OpenSSL RCE".to_owned(),
        synopsis: None,
        cves: vec![cve.to_owned()],
        severity,
        state,
        first_found: Some(first_found),
        last_found: Some(later),
        last_fixed: None,
        port: Some(443),
        protocol: Some("tcp".to_owned()),
        cvss3_score_tenths: Some(98),
        cvss3_vector: None,
        vpr_score_tenths: Some(92),
    };

    let deduped = deduplicate_findings(vec![
        make(
            TenableSeverity::High,
            later,
            TenableFindingState::Open,
            "CVE-2026-0001",
        ),
        make(
            TenableSeverity::Critical,
            earlier,
            TenableFindingState::Reopened,
            "CVE-2026-0002",
        ),
    ]);
    assert_eq!(deduped.len(), 1);
    assert_eq!(deduped[0].severity, TenableSeverity::Critical);
    assert_eq!(deduped[0].first_found, Some(earlier));
    assert_eq!(deduped[0].state, TenableFindingState::Reopened);
    assert_eq!(deduped[0].cves, vec!["CVE-2026-0001", "CVE-2026-0002"]);
}

#[tokio::test]
async fn multi_chunk_export_polls_until_finished_and_merges_chunks() {
    let fake = FakeTenableVm::start().await;
    fake.multi_chunk_export();
    let (_dir, access_path, secret_path) = key_files();
    let config = Config::with_origin_for_test(
        "northwind",
        Deployment::Cloud,
        fake.origin.clone(),
        access_path,
        secret_path,
    );

    let observed = observe(&config, TenableVmParameters::default(), long_deadline()).await;
    assert_eq!(observed.failure, None);
    assert_eq!(observed.health.state, HealthState::Verified);
    assert_eq!(observed.inputs.assets_error, None);
    assert_eq!(observed.inputs.vulns_error, None);
    assert_eq!(observed.inputs.assets.len(), 2);
    assert!(
        observed
            .inputs
            .assets
            .iter()
            .any(|a| a.id == ASSET_WEB_UUID)
    );
    assert!(
        observed
            .inputs
            .assets
            .iter()
            .any(|a| a.id == ASSET_CONTAINER_UUID)
    );

    // Verify status was polled 3 times (QUEUED -> PROCESSING -> FINISHED) and chunks downloaded in order.
    let status_hits = fake
        .requests()
        .iter()
        .filter(|req| req.path == format!("/assets/export/{ASSETS_EXPORT_UUID}/status"))
        .count();
    assert_eq!(status_hits, 3);
}

#[tokio::test]
async fn client_handles_auth_401_missing_secret_and_permission_403() {
    let fake = FakeTenableVm::start().await;

    // 1. Missing secret file -> SecretUnreadable.
    let missing_config = Config::with_origin_for_test(
        "northwind",
        Deployment::Cloud,
        fake.origin.clone(),
        PathBuf::from("/nonexistent/tenable-access-key"),
        PathBuf::from("/nonexistent/tenable-secret-key"),
    );
    let unreadable = observe(
        &missing_config,
        TenableVmParameters::default(),
        long_deadline(),
    )
    .await;
    assert_eq!(unreadable.failure, Some(Failure::SecretUnreadable));
    assert_eq!(unreadable.health.state, HealthState::Degraded);
    assert_eq!(
        unreadable.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );

    // 2. Wrong API keys -> HTTP 401 short-circuits with CredentialsRefused / Revoked.
    fake.clear_requests();
    let (_bad_dir, bad_access, bad_secret) = key_files_with("wrong-access", "wrong-secret");
    let bad_config = Config::with_origin_for_test(
        "northwind",
        Deployment::Cloud,
        fake.origin.clone(),
        bad_access,
        bad_secret,
    );
    let refused = observe(&bad_config, TenableVmParameters::default(), long_deadline()).await;
    assert_eq!(refused.failure, Some(Failure::CredentialsRefused));
    assert_eq!(refused.health.state, HealthState::Revoked);
    assert_eq!(
        refused.inputs.scans_error,
        Some(SourceError::Authentication)
    );
    assert_eq!(
        refused.inputs.assets_error,
        Some(SourceError::Authentication)
    );
    assert_eq!(
        refused.inputs.vulns_error,
        Some(SourceError::Authentication)
    );
    // Short-circuited after the first 401 on GET /scans.
    assert_eq!(fake.requests().len(), 1);

    // 3. HTTP 403 on /assets/v2/export still runs /vulns/export independently and records permission.
    fake.permission_denied_assets_with_overdue_vuln();
    let (_dir, access_path, secret_path) = key_files();
    let config = Config::with_origin_for_test(
        "northwind",
        Deployment::Fedcloud,
        fake.origin.clone(),
        access_path,
        secret_path,
    );
    let partial = observe(&config, TenableVmParameters::default(), long_deadline()).await;
    assert_eq!(partial.failure, None);
    assert_eq!(partial.health.state, HealthState::Degraded);
    assert_eq!(
        partial.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    assert_eq!(
        partial.inputs.assets_error,
        Some(SourceError::PermissionDenied)
    );
    assert_eq!(partial.inputs.vulns_error, None);
    assert_eq!(partial.inputs.findings.len(), 1);
    assert!(
        partial
            .inputs
            .missing_permissions
            .contains(&PERM_ASSETS_AND_VULNS.to_owned())
    );

    // 4. HTTP 403 on /scans records PERM_SCANS_VIEW while exports still succeed.
    fake.scanned_and_clean();
    fake.set_route("GET", "/scans", vec![Page::status(StatusCode::FORBIDDEN)]);
    let scans_403 = observe(&config, TenableVmParameters::default(), long_deadline()).await;
    assert_eq!(
        scans_403.inputs.scans_error,
        Some(SourceError::PermissionDenied)
    );
    assert_eq!(scans_403.inputs.assets_error, None);
    assert_eq!(scans_403.inputs.vulns_error, None);
    assert!(
        scans_403
            .inputs
            .missing_permissions
            .contains(&PERM_SCANS_VIEW.to_owned())
    );
}

#[tokio::test]
async fn client_handles_rate_limits_export_errors_chunk_caps_malformed_json_and_oversized_body() {
    let fake = FakeTenableVm::start().await;
    let (_dir, access_path, secret_path) = key_files();
    let keys = ApiKeys::new(ACCESS_KEY, SECRET_KEY).unwrap();
    let client = TenableVmClient::new_for_test(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));

    // 1. 429 retry then 200 succeeds.
    fake.set_route(
        "GET",
        "/scans",
        vec![
            Page::status(StatusCode::TOO_MANY_REQUESTS).header("retry-after", "0"),
            Page::ok(json!({ "scans": [] })),
        ],
    );
    assert!(client.list_scans(&keys, long_deadline()).await.is_ok());

    // 2. Persistent 429 exhausts retries -> RateLimited.
    fake.set_route(
        "GET",
        "/scans",
        vec![Page::status(StatusCode::TOO_MANY_REQUESTS)],
    );
    assert_eq!(
        client.list_scans(&keys, long_deadline()).await.unwrap_err(),
        SourceError::RateLimited
    );

    // 3. Export status ERROR -> ExportFailed.
    fake.unreadable_export_error();
    let err_listing = client.export_assets(&keys, long_deadline()).await;
    assert_eq!(err_listing.error, Some(SourceError::ExportFailed));

    // 4. Unsafe export_uuid in initiation response -> InvalidResponse (never requested).
    fake.clear_requests();
    fake.set_route(
        "POST",
        "/assets/v2/export",
        vec![Page::ok(json!({ "export_uuid": "../../etc/passwd" }))],
    );
    let bad_uuid = client.export_assets(&keys, long_deadline()).await;
    assert_eq!(bad_uuid.error, Some(SourceError::InvalidResponse));
    assert_eq!(fake.requests().len(), 1);

    // 5. Chunks exceeding max_pages -> PaginationGap.
    let capped_client = TenableVmClient::new_for_test(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1))
        .with_max_pages(2);
    fake.set_route(
        "POST",
        "/assets/v2/export",
        vec![Page::ok(json!({ "export_uuid": ASSETS_EXPORT_UUID }))],
    );
    fake.set_route(
        "GET",
        &format!("/assets/export/{ASSETS_EXPORT_UUID}/status"),
        vec![Page::ok(json!({
            "status": "FINISHED",
            "chunks_available": [1, 2, 3]
        }))],
    );
    let gap = capped_client.export_assets(&keys, long_deadline()).await;
    assert_eq!(gap.error, Some(SourceError::PaginationGap));

    // 6. Malformed JSON in chunk -> InvalidResponse.
    fake.set_route(
        "GET",
        &format!("/assets/export/{ASSETS_EXPORT_UUID}/status"),
        vec![Page::ok(json!({
            "status": "FINISHED",
            "chunks_available": [1]
        }))],
    );
    fake.set_route(
        "GET",
        &format!("/assets/export/{ASSETS_EXPORT_UUID}/chunks/1"),
        vec![Page::raw(StatusCode::OK, b"{not-valid-json".to_vec())],
    );
    let malformed = client.export_assets(&keys, long_deadline()).await;
    assert_eq!(malformed.error, Some(SourceError::InvalidResponse));

    // 7. Oversized body -> ResponseTooLarge.
    let tiny_body_client = TenableVmClient::new_for_test(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1))
        .with_max_response_body_bytes(32);
    fake.set_route(
        "GET",
        "/scans",
        vec![Page::raw(StatusCode::OK, vec![b'a'; 128])],
    );
    assert_eq!(
        tiny_body_client
            .list_scans(&keys, long_deadline())
            .await
            .unwrap_err(),
        SourceError::ResponseTooLarge
    );

    // 8. Raw plugin `output` and unknown sentinels are excluded from normalized findings.
    fake.scanned_and_clean();
    let now = Utc::now();
    fake.set_vulns_export(
        VULNS_EXPORT_UUID,
        vec![vec![vuln_json(&VulnSpec {
            asset_uuid: ASSET_WEB_UUID,
            asset_fqdn: "prod-web-01.corp.example",
            asset_hostname: "prod-web-01",
            asset_ipv4: "10.20.1.10",
            plugin_id: PLUGIN_OPENSSL_CRIT,
            plugin_name: "OpenSSL RCE",
            synopsis: Some("Upgrade OpenSSL."),
            cves: vec!["CVE-2026-99001"],
            severity: "critical",
            state: "OPEN",
            first_found: Some(now - ChronoDuration::days(10)),
            last_found: Some(now),
            last_fixed: None,
            port: 443,
            protocol: "TCP",
            cvss3_score: Some(9.8),
            cvss3_vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            vpr_score: Some(9.4),
        })]],
    );
    let config = Config::with_origin_for_test(
        "northwind",
        Deployment::Cloud,
        fake.origin.clone(),
        access_path,
        secret_path,
    );
    let observed = observe(&config, TenableVmParameters::default(), long_deadline()).await;
    let serialized = serde_json::to_string(&observed.inputs).unwrap();
    assert!(!serialized.contains(RAW_PLUGIN_OUTPUT_SENTINEL));
    assert!(!serialized.contains(UNKNOWN_SECRET_SENTINEL));
    assert!(!serialized.contains(ACCESS_KEY));
    assert!(!serialized.contains(SECRET_KEY));
    assert_eq!(observed.inputs.findings[0].vpr_score_tenths, Some(94));
    assert_eq!(observed.inputs.findings[0].cvss3_score_tenths, Some(98));
}

#[tokio::test]
async fn export_status_with_failed_cancelled_or_missing_chunks_fails_closed() {
    let fake = FakeTenableVm::start().await;
    let (_dir, access_path, secret_path) = key_files();
    let keys = ApiKeys::new(ACCESS_KEY, SECRET_KEY).unwrap();
    let client = TenableVmClient::new_for_test(fake.origin.clone())
        .unwrap()
        .with_backoff_unit(Duration::from_millis(1));
    let config = Config::with_origin_for_test(
        "northwind",
        Deployment::Cloud,
        fake.origin.clone(),
        access_path,
        secret_path,
    );
    let params = TenableVmParameters::uniform(Some(7), Some(14), Some(30), Vec::new());

    // 1. FINISHED vulnerability export with non-empty chunks_failed must fail closed and never
    //    mark scan_complete_for_feed or pass SLA.
    fake.scanned_and_clean();
    fake.set_route(
        "GET",
        &format!("/vulns/export/{VULNS_EXPORT_UUID}/status"),
        vec![Page::ok(json!({
            "uuid": VULNS_EXPORT_UUID,
            "status": "FINISHED",
            "reason": "1 of 2 chunks failed to process. The remaining chunks are available for download.",
            "chunks_available": [1],
            "chunks_failed": [2],
            "chunks_cancelled": [],
            "total_chunks": 2
        }))],
    );
    let failed_vuln_chunk = observe(&config, params.clone(), long_deadline()).await;
    assert_eq!(
        failed_vuln_chunk.inputs.vulns_error,
        Some(SourceError::ExportFailed)
    );
    assert_eq!(failed_vuln_chunk.health.state, HealthState::Degraded);
    assert!(!scan_complete_for_feed(
        &failed_vuln_chunk.inputs,
        failed_vuln_chunk.failure
    ));
    assert_eq!(
        assess_sla(&failed_vuln_chunk.inputs).outcome,
        Outcome::InsufficientEvidence
    );

    // 2. FINISHED asset export with non-empty chunks_failed must fail closed and never pass
    //    assets-scanned or mark scan_complete_for_feed.
    fake.scanned_and_clean();
    fake.set_route(
        "GET",
        &format!("/assets/export/{ASSETS_EXPORT_UUID}/status"),
        vec![Page::ok(json!({
            "status": "FINISHED",
            "chunks_available": [1],
            "chunks_failed": [2],
            "chunks_cancelled": []
        }))],
    );
    let failed_asset_chunk = observe(&config, params.clone(), long_deadline()).await;
    assert_eq!(
        failed_asset_chunk.inputs.assets_error,
        Some(SourceError::ExportFailed)
    );
    assert!(!scan_complete_for_feed(
        &failed_asset_chunk.inputs,
        failed_asset_chunk.failure
    ));
    assert_eq!(
        assess_scanned(&failed_asset_chunk.inputs).outcome,
        Outcome::InsufficientEvidence
    );

    // 3. FINISHED vulnerability export with non-empty chunks_cancelled must fail closed.
    fake.scanned_and_clean();
    fake.set_route(
        "GET",
        &format!("/vulns/export/{VULNS_EXPORT_UUID}/status"),
        vec![Page::ok(json!({
            "status": "FINISHED",
            "chunks_available": [1],
            "chunks_failed": [],
            "chunks_cancelled": [2]
        }))],
    );
    let cancelled_vuln_chunk = observe(&config, params.clone(), long_deadline()).await;
    assert_eq!(
        cancelled_vuln_chunk.inputs.vulns_error,
        Some(SourceError::ExportFailed)
    );
    assert!(!scan_complete_for_feed(
        &cancelled_vuln_chunk.inputs,
        cancelled_vuln_chunk.failure
    ));
    assert_eq!(
        assess_sla(&cancelled_vuln_chunk.inputs).outcome,
        Outcome::InsufficientEvidence
    );

    // 4. PROCESSING export that already reports failed/cancelled chunks fails immediately on the
    //    first poll without waiting for completion.
    fake.scanned_and_clean();
    fake.clear_requests();
    fake.set_route(
        "GET",
        &format!("/vulns/export/{VULNS_EXPORT_UUID}/status"),
        vec![Page::ok(json!({
            "status": "PROCESSING",
            "chunks_available": [],
            "chunks_failed": [1],
            "chunks_cancelled": [2]
        }))],
    );
    let proc_failed = client.export_vulns(&keys, long_deadline()).await;
    assert_eq!(proc_failed.error, Some(SourceError::ExportFailed));
    let status_polls = fake
        .requests()
        .iter()
        .filter(|req| req.path == format!("/vulns/export/{VULNS_EXPORT_UUID}/status"))
        .count();
    assert_eq!(status_polls, 1);

    // 5. FINISHED export omitting chunks_available (or setting it to null) fails closed with
    //    InvalidResponse and scan_complete_for_feed == false.
    for payload in [
        json!({ "status": "FINISHED" }),
        json!({ "status": "FINISHED", "chunks_available": null }),
    ] {
        fake.scanned_and_clean();
        fake.set_route(
            "GET",
            &format!("/assets/export/{ASSETS_EXPORT_UUID}/status"),
            vec![Page::ok(payload)],
        );
        let missing_chunks = observe(&config, params.clone(), long_deadline()).await;
        assert_eq!(
            missing_chunks.inputs.assets_error,
            Some(SourceError::InvalidResponse)
        );
        assert!(!scan_complete_for_feed(
            &missing_chunks.inputs,
            missing_chunks.failure
        ));
        assert_eq!(
            assess_scanned(&missing_chunks.inputs).outcome,
            Outcome::InsufficientEvidence
        );
    }
}
