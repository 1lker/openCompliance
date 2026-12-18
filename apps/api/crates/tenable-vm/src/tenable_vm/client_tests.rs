//! Unit tests for Tenable VM configuration, credential handling, timestamp parsing, export UUID
//! validation, async export polling, chunk pagination, deduplication, and HTTP error handling.

use std::{collections::HashMap, path::PathBuf, time::Duration};

use axum::http::StatusCode;
use open_compliance_core::access::AccessPolicy;
use tokio::time::Instant;
use url::Url;

use super::{
    ACCESS_KEY_FILE, Config, DEPLOYMENT, Deployment, Failure, PERM_ASSETS_AND_VULNS,
    PERM_SCANS_VIEW, SECRET_KEY_FILE, SourceError, TenableVmParameters, WORKSPACE,
    client::{ApiKeys, TenableVmClient, is_safe_export_uuid},
    is_official_origin, observe,
    test_support::{ASSETS_EXPORT_UUID, FakeTenableVm, Page, key_files, key_files_with},
};
use crate::connector_contract::{CoverageReason, health::HealthState};

fn prod_policy() -> AccessPolicy {
    AccessPolicy::new("https://compliance.example", false, false).unwrap()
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

    use super::rules;
    use crate::test_settings::Value;
    let mut settings = rules::RuleSettings::defaults();
    settings.scanned = settings.scanned.with_for(
        rules::SCANNED_PARAMETERS.parameters,
        rules::SCAN_WINDOW_DAYS.key,
        Value::Days { days: 7 },
    );
    for key in [
        rules::SCAN_WINDOW_DAYS.key,
        rules::CRITICAL_DAYS.key,
        rules::HIGH_DAYS.key,
    ] {
        settings.sla = settings.sla.with_for(
            rules::SLA_PARAMETERS.parameters,
            key,
            Value::Days { days: 7 },
        );
    }
    fake.scan_too_old_and_never_scanned();
    let scans = observe(&config, settings.parameters(), long_deadline())
        .await
        .inputs;
    let result = rules::scanned_result(
        "northwind",
        &scans,
        &rules::assess_scanned(&scans),
        &settings.scanned,
        scans.observed_at,
    );
    assert_eq!(
        result
            .failing_resources()
            .iter()
            .map(|item| item.name.as_str())
            .collect::<Vec<_>>(),
        [
            super::test_support::ASSET_STALE_UUID,
            super::test_support::ASSET_NEVER_SCANNED_UUID
        ]
    );

    fake.critical_and_high_past_deadline();
    let mut inputs = observe(&config, settings.parameters(), long_deadline())
        .await
        .inputs;
    let overdue = |inputs: &super::model::Inputs| {
        rules::sla_result(
            "northwind",
            inputs,
            &rules::assess_sla(inputs),
            &settings.sla,
            inputs.observed_at,
        )
    };
    let result = overdue(&inputs);
    assert_eq!(result.failing_resources().len(), 1);
    assert_eq!(
        result.failing_resources()[0].id,
        format!("asset/{}", super::test_support::ASSET_WEB_UUID)
    );
    inputs.assets_error = Some(SourceError::PaginationGap);
    assert!(overdue(&inputs).failing_resources().is_empty());
}
