//! Unit tests for Tenable VM compliance rules, operator settings, vulnerability feed extraction,
//! offline receipt and portable bundle replay, tamper detection, large-fleet trimming, and secret
//! hygiene.

use std::time::Duration;

use axum::http::StatusCode;
use chrono::{Duration as ChronoDuration, Utc};
use open_compliance_core::canonical_json::sha256_hex;
use serde_json::{Value as JsonValue, json};
use tokio::time::Instant;

use super::{
    Config, Deployment, Failure, collect_with_settings,
    model::{
        DisposedVulnerability, Inputs, SourceError, TenableAsset, TenableFinding,
        TenableFindingState, TenableSeverity, TenableVmParameters, VulnerabilityDisposition,
        finding_external_key,
    },
    routes::{CREDENTIAL_SOURCE_HINT, PERMISSION_PURPOSES},
    rules::{
        AssetScanStatus, CATALOG, CRITICAL_DAYS, FindingStatus, HIGH_DAYS, IN_SCOPE_ASSETS, JUDGES,
        Outcome, PARAMETER_INPUTS, PARAMETERS, RULES, Receipt, RuleSettings, SCAN_WINDOW_DAYS,
        SCANNED_PARAMETERS, SCANNED_RULE, SLA_PARAMETERS, SLA_RULE, ScopeSource, assess_scanned,
        assess_sla, assets_and_vulns_permission_granted, scan_complete_for_feed, scanned_result,
        scans_permission_granted, sla_result, valid_in_scope_asset, vulnerability_feed_findings,
    },
    store::receipt_rule_decided,
    test_support::{
        ACCESS_KEY, ASSET_API_UUID, ASSET_NEVER_SCANNED_UUID, ASSET_STALE_UUID, ASSET_WEB_UUID,
        FakeTenableVm, PLUGIN_NGINX_HIGH, PLUGIN_OPENSSL_CRIT, PLUGIN_TLS_LOW, Page,
        RAW_PLUGIN_OUTPUT_SENTINEL, SECRET_KEY, UNKNOWN_SECRET_SENTINEL, key_files,
    },
};
use crate::{
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome as ContractOutcome,
        health::HealthState,
        portable::{self, Bundle},
    },
    test_settings::{Settings, Value},
    vulnerability_feed::FeedSeverity,
};

fn default_test_deadline() -> Instant {
    Instant::now() + Duration::from_secs(30)
}

fn configured_settings(
    scan_window_days: Option<u16>,
    critical_days: Option<u16>,
    high_days: Option<u16>,
    in_scope_override: Option<Vec<&str>>,
) -> RuleSettings {
    let mut scanned = Settings::defaults(SCANNED_PARAMETERS.parameters);
    let mut sla = Settings::defaults(SLA_PARAMETERS.parameters);
    if let Some(days) = scan_window_days {
        scanned = scanned.with_for(
            SCANNED_PARAMETERS.parameters,
            SCAN_WINDOW_DAYS.key,
            Value::Days { days },
        );
        sla = sla.with_for(
            SLA_PARAMETERS.parameters,
            SCAN_WINDOW_DAYS.key,
            Value::Days { days },
        );
    }
    if let Some(days) = critical_days {
        sla = sla.with_for(
            SLA_PARAMETERS.parameters,
            CRITICAL_DAYS.key,
            Value::Days { days },
        );
    }
    if let Some(days) = high_days {
        sla = sla.with_for(
            SLA_PARAMETERS.parameters,
            HIGH_DAYS.key,
            Value::Days { days },
        );
    }
    if let Some(assets) = in_scope_override {
        let names: Vec<String> = assets.into_iter().map(str::to_owned).collect();
        scanned = scanned.with_for(
            SCANNED_PARAMETERS.parameters,
            IN_SCOPE_ASSETS.key,
            Value::Names {
                names: names.clone(),
            },
        );
        sla = sla.with_for(
            SLA_PARAMETERS.parameters,
            IN_SCOPE_ASSETS.key,
            Value::Names { names },
        );
    }
    RuleSettings { scanned, sla }
}

fn verify_portable_round_trip(workspace: &str, result: &CheckResult, expected: ContractOutcome) {
    assert!(
        portable::fits(workspace, result),
        "portable bundle must fit within MAX_BYTES (64 KiB)"
    );
    let bundle = portable::export(workspace, result).expect("bundle exports");
    let verified = bundle
        .replay_judged(RULES, &JUDGES)
        .expect("portable bundle must replay offline cleanly");
    assert_eq!(verified.outcome, expected);
}

fn readdressed_bundle(
    workspace: &str,
    result: &CheckResult,
    edit: impl FnOnce(&mut JsonValue),
) -> Bundle {
    let mut bundle = portable::export(workspace, result).unwrap();
    edit(&mut bundle.record);
    bundle.record.sort_all_objects();
    let digest = sha256_hex(&serde_json::to_vec(&bundle.record).unwrap());
    bundle.check_id = format!("{}-{digest}", result.collection().rule.check_prefix);
    bundle
}

#[test]
fn catalog_rules_parameters_and_inputs_have_no_invented_defaults() {
    assert_eq!(RULES.len(), 2);
    assert_eq!(CATALOG.len(), 2);
    assert_eq!(PARAMETERS.len(), 2);
    assert_eq!(PARAMETER_INPUTS.len(), 4);
    assert_eq!(JUDGES.len(), 2);
    assert_eq!(PERMISSION_PURPOSES.len(), 2);
    assert!(!CREDENTIAL_SOURCE_HINT.contains("OPEN_COMPLIANCE_"));

    for group in &PARAMETERS {
        for param in group.parameters {
            assert_eq!(
                param.default, None,
                "parameter {} must have default: None",
                param.key
            );
        }
    }
    assert!(valid_in_scope_asset("prod-web-01.corp.example"));
    assert!(!valid_in_scope_asset(""));
    assert!(!valid_in_scope_asset("   "));
    assert!(!valid_in_scope_asset("bad\nasset"));
    assert!(!valid_in_scope_asset(&"x".repeat(257)));
}

#[tokio::test]
async fn fixture_scanned_and_clean_passes_both_rules_feeds_register_and_replays() {
    let fake = FakeTenableVm::start().await;
    fake.scanned_and_clean();
    let (_dir, access_path, secret_path) = key_files();
    let config = Config::with_origin_for_test(
        "northwind",
        Deployment::Cloud,
        fake.origin,
        access_path,
        secret_path,
    );
    let settings = configured_settings(Some(7), Some(14), Some(30), None);

    let collected =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.scanned.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.scanned.coverage, CoverageState::Complete);
    assert_eq!(collected.receipt.scanned.in_scope_assets, 2);
    assert_eq!(collected.receipt.scanned.recently_scanned, 2);
    assert_eq!(collected.receipt.scanned.scans_summary.configured_scans, 2);
    assert_eq!(collected.receipt.scanned.scans_summary.completed_scans, 2);
    assert_eq!(
        collected
            .receipt
            .scanned
            .scans_summary
            .internal_or_agent_scans,
        1
    );
    assert_eq!(
        collected
            .receipt
            .scanned
            .scans_summary
            .external_or_remote_scans,
        1
    );

    // Closure timestamp captured on the asset with the FIXED OpenSSH finding.
    let web_asset = collected
        .receipt
        .scanned
        .assets
        .iter()
        .find(|a| a.id == ASSET_WEB_UUID)
        .unwrap();
    assert_eq!(web_asset.fixed_count, 1);
    assert!(web_asset.latest_closure_at.is_some());
    assert_eq!(web_asset.open_low, 1);

    assert_eq!(collected.receipt.sla.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.sla.coverage, CoverageState::Complete);
    assert_eq!(collected.receipt.sla.open_low, 1);
    assert_eq!(collected.receipt.sla.fixed_count, 1);
    assert_eq!(collected.receipt.overall_outcome(), Outcome::Passed);
    assert_eq!(
        collected.receipt.replay(),
        Some((Outcome::Passed, Outcome::Passed))
    );
    assert!(scan_complete_for_feed(
        &collected.receipt.inputs,
        collected.failure
    ));
    assert_eq!(
        assets_and_vulns_permission_granted(&collected.receipt.inputs, collected.failure),
        Some(true)
    );
    assert_eq!(
        scans_permission_granted(&collected.receipt.inputs, collected.failure),
        Some(true)
    );

    // Feed emits only the open low finding (skips FIXED and info).
    let feed = vulnerability_feed_findings(&collected.receipt.inputs);
    assert_eq!(feed.len(), 1);
    assert_eq!(feed[0].severity, FeedSeverity::Low);
    assert_eq!(
        feed[0].external_key,
        format!("tenable_vm:cloud:{ASSET_WEB_UUID}:{PLUGIN_TLS_LOW}:443/tcp")
    );
    assert_eq!(feed[0].severity_scale, Some("cvss_v3"));

    let scanned_check = scanned_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.scanned,
        &collected.scanned_settings,
        collected.started_at,
    );
    let sla_check = sla_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.sla,
        &collected.sla_settings,
        collected.started_at,
    );
    verify_portable_round_trip("northwind", &scanned_check, ContractOutcome::Passed);
    verify_portable_round_trip("northwind", &sla_check, ContractOutcome::Passed);

    // Zero secret or raw plugin output leakage in receipt or portable bundles.
    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let bundle_json =
        serde_json::to_string(&portable::export("northwind", &sla_check).unwrap()).unwrap();
    for text in [&receipt_json, &bundle_json] {
        assert!(!text.contains(ACCESS_KEY));
        assert!(!text.contains(SECRET_KEY));
        assert!(!text.contains(RAW_PLUGIN_OUTPUT_SENTINEL));
        assert!(!text.contains(UNKNOWN_SECRET_SENTINEL));
    }
}

#[tokio::test]
async fn fixture_scan_too_old_and_never_scanned_fail_coverage_and_block_sla() {
    let fake = FakeTenableVm::start().await;
    fake.scan_too_old_and_never_scanned();
    let (_dir, access_path, secret_path) = key_files();
    let config = Config::with_origin_for_test(
        "northwind",
        Deployment::Cloud,
        fake.origin,
        access_path,
        secret_path,
    );
    let settings = configured_settings(Some(7), Some(14), Some(30), None);

    let collected =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
    assert_eq!(collected.receipt.scanned.outcome, Outcome::Failed);
    assert_eq!(collected.receipt.scanned.coverage, CoverageState::Complete);
    assert_eq!(collected.receipt.scanned.recently_scanned, 1);
    assert_eq!(collected.receipt.scanned.stale_assets, 1);
    assert_eq!(collected.receipt.scanned.never_scanned, 1);

    let stale = collected
        .receipt
        .scanned
        .assets
        .iter()
        .find(|a| a.id == ASSET_STALE_UUID)
        .unwrap();
    assert_eq!(stale.scan_status, AssetScanStatus::Stale);
    let never = collected
        .receipt
        .scanned
        .assets
        .iter()
        .find(|a| a.id == ASSET_NEVER_SCANNED_UUID)
        .unwrap();
    assert_eq!(never.scan_status, AssetScanStatus::NeverScanned);
    assert_eq!(never.last_scan_at, None);

    // SLA cannot pass while an asset is stale or never scanned.
    assert_eq!(collected.receipt.sla.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        collected.receipt.replay(),
        Some((Outcome::Failed, Outcome::InsufficientEvidence))
    );

    let scanned_check = scanned_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.scanned,
        &collected.scanned_settings,
        collected.started_at,
    );
    let sla_check = sla_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.sla,
        &collected.sla_settings,
        collected.started_at,
    );
    verify_portable_round_trip("northwind", &scanned_check, ContractOutcome::Failed);
    verify_portable_round_trip(
        "northwind",
        &sla_check,
        ContractOutcome::InsufficientEvidence,
    );

    // Changing scan_window_days to unset: never_scanned STILL fails (`Failed` over `SettingNotSet`)!
    let unset_window = configured_settings(None, Some(14), Some(30), None);
    assert_eq!(
        collected.receipt.replay_with_settings(&unset_window),
        Some((Outcome::Failed, Outcome::InsufficientEvidence))
    );
}

#[tokio::test]
async fn fixture_critical_and_high_past_deadline_and_open_compliance_dispositions() {
    let fake = FakeTenableVm::start().await;
    fake.critical_and_high_past_deadline();
    let (_dir, access_path, secret_path) = key_files();
    let config = Config::with_origin_for_test(
        "northwind",
        Deployment::Cloud,
        fake.origin,
        access_path,
        secret_path,
    );
    let settings = configured_settings(Some(7), Some(14), Some(30), None);

    // 1. Without dispositions -> scanned Passes, SLA Fails (1 overdue critical + 1 overdue high).
    let collected =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
    assert_eq!(collected.receipt.scanned.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.sla.outcome, Outcome::Failed);
    assert_eq!(collected.receipt.sla.overdue_critical, 1);
    assert_eq!(collected.receipt.sla.overdue_high, 1);
    assert_eq!(collected.receipt.sla.open_critical, 2);
    assert_eq!(collected.receipt.sla.open_high, 1);
    assert_eq!(
        collected.receipt.replay(),
        Some((Outcome::Passed, Outcome::Failed))
    );

    let sla_check = sla_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.sla,
        &collected.sla_settings,
        collected.started_at,
    );
    verify_portable_round_trip("northwind", &sla_check, ContractOutcome::Failed);

    // 2. With active Open Compliance dispositions covering both overdue findings -> SLA Passes!
    let dispositions = vec![
        DisposedVulnerability {
            external_key: format!(
                "tenable_vm:cloud:{ASSET_WEB_UUID}:{PLUGIN_OPENSSL_CRIT}:443/tcp"
            ),
            disposition: VulnerabilityDisposition::Accepted,
        },
        DisposedVulnerability {
            external_key: format!("tenable_vm:cloud:{ASSET_WEB_UUID}:{PLUGIN_NGINX_HIGH}:443/tcp"),
            disposition: VulnerabilityDisposition::FalsePositive,
        },
    ];
    let with_disp =
        collect_with_settings(&config, dispositions, &settings, default_test_deadline()).await;
    assert_eq!(with_disp.receipt.sla.outcome, Outcome::Passed);
    assert_eq!(with_disp.receipt.sla.overdue_critical, 0);
    assert_eq!(with_disp.receipt.sla.overdue_high, 0);
    assert_eq!(with_disp.receipt.sla.disposed_count, 2);
    assert!(
        with_disp
            .receipt
            .sla
            .open_findings
            .iter()
            .any(|f| f.status == FindingStatus::Accepted)
    );
    assert!(
        with_disp
            .receipt
            .sla
            .open_findings
            .iter()
            .any(|f| f.status == FindingStatus::FalsePositive)
    );

    let disp_sla_check = sla_result(
        "northwind",
        &with_disp.receipt.inputs,
        &with_disp.receipt.sla,
        &with_disp.sla_settings,
        with_disp.started_at,
    );
    verify_portable_round_trip("northwind", &disp_sla_check, ContractOutcome::Passed);

    // 3. Unset high_days while critical is already proven overdue -> Failed takes precedence over SettingNotSet!
    let unset_high = configured_settings(Some(7), Some(14), None, None);
    let (replayed_scanned, replayed_sla) = collected
        .receipt
        .replay_assessments_with_settings(&unset_high)
        .unwrap();
    assert_eq!(replayed_scanned.outcome, Outcome::Passed);
    assert_eq!(replayed_sla.outcome, Outcome::Failed);
    assert!(
        !replayed_sla
            .coverage_reasons
            .contains(&CoverageReason::SettingNotSet)
    );
}

#[tokio::test]
async fn fixture_unreadable_export_and_partial_assets_403_with_overdue_vuln() {
    let fake = FakeTenableVm::start().await;
    let (_dir, access_path, secret_path) = key_files();
    let config = Config::with_origin_for_test(
        "northwind",
        Deployment::Fedcloud,
        fake.origin.clone(),
        access_path,
        secret_path,
    );
    let settings = configured_settings(Some(7), Some(14), Some(30), None);

    // 1. Export status ERROR/CANCELLED -> both InsufficientEvidence, scan_complete = false.
    fake.unreadable_export_error();
    let errored =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
    assert_eq!(
        errored.receipt.scanned.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(errored.receipt.sla.outcome, Outcome::InsufficientEvidence);
    assert!(!scan_complete_for_feed(
        &errored.receipt.inputs,
        errored.failure
    ));

    let err_scanned_check = scanned_result(
        "northwind",
        &errored.receipt.inputs,
        &errored.receipt.scanned,
        &errored.scanned_settings,
        errored.started_at,
    );
    let err_sla_check = sla_result(
        "northwind",
        &errored.receipt.inputs,
        &errored.receipt.sla,
        &errored.sla_settings,
        errored.started_at,
    );
    verify_portable_round_trip(
        "northwind",
        &err_scanned_check,
        ContractOutcome::InsufficientEvidence,
    );
    verify_portable_round_trip(
        "northwind",
        &err_sla_check,
        ContractOutcome::InsufficientEvidence,
    );

    // 2. FedRAMP 403 on /assets/v2/export + overdue critical on /vulns/export:
    //    assets-scanned@1 -> InsufficientEvidence (Unknown, MissingPermission),
    //    critical-high-within-sla@1 -> Failed (Partial, MissingPermission), scan_complete = false.
    fake.permission_denied_assets_with_overdue_vuln();
    let partial =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
    assert_eq!(
        partial.receipt.scanned.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(partial.receipt.scanned.coverage, CoverageState::Unknown);
    assert_eq!(partial.receipt.sla.outcome, Outcome::Failed);
    assert_eq!(partial.receipt.sla.coverage, CoverageState::Partial);
    assert!(
        partial
            .receipt
            .sla
            .coverage_reasons
            .contains(&CoverageReason::MissingPermission)
    );
    assert!(!scan_complete_for_feed(
        &partial.receipt.inputs,
        partial.failure
    ));

    let partial_scanned = scanned_result(
        "northwind",
        &partial.receipt.inputs,
        &partial.receipt.scanned,
        &partial.scanned_settings,
        partial.started_at,
    );
    let partial_sla = sla_result(
        "northwind",
        &partial.receipt.inputs,
        &partial.receipt.sla,
        &partial.sla_settings,
        partial.started_at,
    );
    verify_portable_round_trip(
        "northwind",
        &partial_scanned,
        ContractOutcome::InsufficientEvidence,
    );
    verify_portable_round_trip("northwind", &partial_sla, ContractOutcome::Failed);

    // 3. /scans-only 403 does NOT block deciding assets-scanned@1 or SLA when exports succeed!
    fake.scanned_and_clean();
    fake.set_route("GET", "/scans", vec![Page::status(StatusCode::FORBIDDEN)]);
    let scans_403 =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
    assert_eq!(scans_403.receipt.scanned.outcome, Outcome::Passed);
    assert_eq!(scans_403.receipt.scanned.coverage, CoverageState::Complete);
    assert_eq!(scans_403.receipt.sla.outcome, Outcome::Passed);
    assert_eq!(scans_403.receipt.sla.coverage, CoverageState::Complete);
    assert_eq!(
        scans_permission_granted(&scans_403.receipt.inputs, scans_403.failure),
        Some(false)
    );
}

#[test]
fn in_scope_assets_worst_case_matching_missing_assets_and_feed_decoupling() {
    let now = Utc::now();
    let inputs = Inputs {
        deployment: Deployment::Cloud,
        observed_at: now,
        parameters: TenableVmParameters::uniform(
            Some(7),
            Some(14),
            Some(30),
            vec![
                "PROD-WEB-01.CORP.EXAMPLE".to_owned(),
                "missing-host.corp.example".to_owned(),
            ],
        ),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        scans_error: None,
        assets_error: None,
        vulns_error: None,
        scans: Vec::new(),
        assets: vec![
            // Two records share the same FQDN (agent + cloud): worst-case scan status must win!
            TenableAsset {
                id: ASSET_WEB_UUID.to_owned(),
                display_name: "prod-web-01.corp.example".to_owned(),
                identifiers: vec![
                    ASSET_WEB_UUID.to_owned(),
                    "prod-web-01.corp.example".to_owned(),
                ],
                types: vec!["host".to_owned()],
                sources: vec!["NESSUS_AGENT".to_owned()],
                operating_systems: vec!["Ubuntu 24.04".to_owned()],
                has_agent: true,
                last_seen: Some(now),
                last_scan_at: Some(now - ChronoDuration::hours(2)),
            },
            TenableAsset {
                id: "22222222-2222-4333-8444-555555555599".to_owned(),
                display_name: "prod-web-01.corp.example".to_owned(),
                identifiers: vec![
                    "22222222-2222-4333-8444-555555555599".to_owned(),
                    "prod-web-01.corp.example".to_owned(),
                ],
                types: vec!["cloud_resource".to_owned()],
                sources: vec!["AWS".to_owned()],
                operating_systems: Vec::new(),
                has_agent: false,
                last_seen: Some(now),
                last_scan_at: Some(now - ChronoDuration::days(20)),
            },
            // Out-of-scope asset with an open finding: feed MUST still emit it!
            TenableAsset {
                id: ASSET_API_UUID.to_owned(),
                display_name: "out-of-scope-api.corp.example".to_owned(),
                identifiers: vec![
                    ASSET_API_UUID.to_owned(),
                    "out-of-scope-api.corp.example".to_owned(),
                ],
                types: vec!["host".to_owned()],
                sources: vec!["NESSUS_SCAN".to_owned()],
                operating_systems: Vec::new(),
                has_agent: false,
                last_seen: Some(now),
                last_scan_at: Some(now - ChronoDuration::hours(1)),
            },
        ],
        findings: vec![TenableFinding {
            asset_uuid: ASSET_API_UUID.to_owned(),
            asset_name: "out-of-scope-api.corp.example".to_owned(),
            asset_identifiers: vec![
                ASSET_API_UUID.to_owned(),
                "out-of-scope-api.corp.example".to_owned(),
            ],
            plugin_id: PLUGIN_OPENSSL_CRIT,
            plugin_name: "Out-of-scope OpenSSL RCE".to_owned(),
            synopsis: None,
            cves: vec!["CVE-2026-99001".to_owned()],
            severity: TenableSeverity::Critical,
            state: TenableFindingState::Open,
            first_found: Some(now - ChronoDuration::days(60)),
            last_found: Some(now),
            last_fixed: None,
            port: Some(443),
            protocol: Some("tcp".to_owned()),
            cvss3_score_tenths: Some(98),
            cvss3_vector: None,
            vpr_score_tenths: None,
        }],
    };

    let scanned = assess_scanned(&inputs);
    assert_eq!(scanned.scope_source, ScopeSource::Parameter);
    assert_eq!(scanned.outcome, Outcome::Failed);
    assert_eq!(scanned.missing_from_scanner, 1);
    assert_eq!(scanned.stale_assets, 1);
    let prod_web = scanned
        .assets
        .iter()
        .find(|a| a.name == "prod-web-01.corp.example")
        .unwrap();
    assert_eq!(prod_web.scan_status, AssetScanStatus::Stale);

    // Out-of-scope overdue finding does NOT trigger SLA failure, but IS emitted to vulnerability feed.
    let sla = assess_sla(&inputs);
    assert_eq!(sla.overdue_critical, 0);
    assert_eq!(sla.outcome, Outcome::InsufficientEvidence);
    let feed = vulnerability_feed_findings(&inputs);
    assert_eq!(feed.len(), 1);
    assert_eq!(
        feed[0].external_key,
        finding_external_key(Deployment::Cloud, &inputs.findings[0])
    );
}

#[test]
fn unset_settings_zero_assets_missing_first_found_and_rule_scope_decided() {
    let now = Utc::now();

    // 1. Zero assets in complete export -> InsufficientEvidence and scan_complete_for_feed = false.
    let empty_inputs = Inputs {
        deployment: Deployment::Cloud,
        observed_at: now,
        parameters: TenableVmParameters::uniform(Some(7), Some(14), Some(30), Vec::new()),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        scans_error: None,
        assets_error: None,
        vulns_error: None,
        scans: Vec::new(),
        assets: Vec::new(),
        findings: Vec::new(),
    };
    assert_eq!(
        assess_scanned(&empty_inputs).outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        assess_sla(&empty_inputs).outcome,
        Outcome::InsufficientEvidence
    );
    assert!(!scan_complete_for_feed(&empty_inputs, None));

    // 2. Unset scan_window_days on cleanly scanned assets -> SettingNotSet on both rules.
    let clean_asset = TenableAsset {
        id: ASSET_WEB_UUID.to_owned(),
        display_name: "prod-web-01.corp.example".to_owned(),
        identifiers: vec![ASSET_WEB_UUID.to_owned()],
        types: vec!["host".to_owned()],
        sources: vec!["NESSUS_AGENT".to_owned()],
        operating_systems: Vec::new(),
        has_agent: true,
        last_seen: Some(now),
        last_scan_at: Some(now - ChronoDuration::days(5)),
    };
    let unset_inputs = Inputs {
        deployment: Deployment::Cloud,
        observed_at: now,
        parameters: TenableVmParameters::default(),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        scans_error: None,
        assets_error: None,
        vulns_error: None,
        scans: Vec::new(),
        assets: vec![clean_asset.clone()],
        findings: Vec::new(),
    };
    let receipt_unset = Receipt::new(unset_inputs.clone());
    assert_eq!(receipt_unset.scanned.outcome, Outcome::InsufficientEvidence);
    assert!(
        receipt_unset
            .scanned
            .coverage_reasons
            .contains(&CoverageReason::SettingNotSet)
    );
    assert_eq!(
        receipt_unset.scanned.missing_parameters,
        vec!["scan_window_days"]
    );
    assert_eq!(receipt_unset.sla.outcome, Outcome::InsufficientEvidence);
    assert!(
        receipt_unset
            .sla
            .coverage_reasons
            .contains(&CoverageReason::SettingNotSet)
    );
    let unset_settings = RuleSettings::defaults();
    let unset_scanned_check = scanned_result(
        "northwind",
        &receipt_unset.inputs,
        &receipt_unset.scanned,
        &unset_settings.scanned,
        now,
    );
    verify_portable_round_trip(
        "northwind",
        &unset_scanned_check,
        ContractOutcome::InsufficientEvidence,
    );

    // 3. Missing first_found on open critical finding -> InsufficientEvidence.
    let missing_ff_inputs = Inputs {
        deployment: Deployment::Cloud,
        observed_at: now,
        parameters: TenableVmParameters::uniform(Some(7), Some(14), Some(30), Vec::new()),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        scans_error: None,
        assets_error: None,
        vulns_error: None,
        scans: Vec::new(),
        assets: vec![clean_asset.clone()],
        findings: vec![TenableFinding {
            asset_uuid: ASSET_WEB_UUID.to_owned(),
            asset_name: "prod-web-01.corp.example".to_owned(),
            asset_identifiers: vec![ASSET_WEB_UUID.to_owned()],
            plugin_id: PLUGIN_OPENSSL_CRIT,
            plugin_name: "Missing timestamp critical".to_owned(),
            synopsis: None,
            cves: Vec::new(),
            severity: TenableSeverity::Critical,
            state: TenableFindingState::Open,
            first_found: None,
            last_found: Some(now),
            last_fixed: None,
            port: None,
            protocol: None,
            cvss3_score_tenths: None,
            cvss3_vector: None,
            vpr_score_tenths: None,
        }],
    };
    let missing_ff_receipt = Receipt::new(missing_ff_inputs);
    assert_eq!(
        missing_ff_receipt.sla.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(missing_ff_receipt.sla.missing_first_found_count, 1);
    let cfg = configured_settings(Some(7), Some(14), Some(30), None);
    let missing_ff_check = sla_result(
        "northwind",
        &missing_ff_receipt.inputs,
        &missing_ff_receipt.sla,
        &cfg.sla,
        now,
    );
    verify_portable_round_trip(
        "northwind",
        &missing_ff_check,
        ContractOutcome::InsufficientEvidence,
    );

    // 4. `receipt_rule_decided` invalidates when scan_window_days tightens and flips Passed -> Failed.
    let mut decided_inputs = unset_inputs;
    decided_inputs.parameters =
        TenableVmParameters::uniform(Some(7), Some(14), Some(30), Vec::new());
    let decided_receipt = Receipt::new(decided_inputs);
    assert!(receipt_rule_decided(
        &decided_receipt,
        "passed",
        "passed",
        &configured_settings(Some(7), Some(14), Some(30), None),
        SCANNED_RULE.id,
    ));
    assert!(!receipt_rule_decided(
        &decided_receipt,
        "passed",
        "passed",
        &configured_settings(Some(3), Some(14), Some(30), None),
        SCANNED_RULE.id,
    ));
    assert!(!receipt_rule_decided(
        &decided_receipt,
        "passed",
        "passed",
        &configured_settings(None, Some(14), Some(30), None),
        SLA_RULE.id,
    ));
}

#[test]
fn large_fleet_fits_within_64kib_portable_limit_and_detects_tampering() {
    let now = Utc::now();
    let mut assets = Vec::new();
    let mut findings = Vec::new();
    for i in 0..300u32 {
        let uuid = format!("22222222-2222-4333-8444-{i:012}");
        let name = format!("prod-worker-{i:03}.us-east-1.corp.example");
        assets.push(TenableAsset {
            id: uuid.clone(),
            display_name: name.clone(),
            identifiers: vec![uuid.clone(), name.clone()],
            types: vec!["host".to_owned()],
            sources: vec!["NESSUS_AGENT".to_owned()],
            operating_systems: vec!["Ubuntu 24.04 LTS".to_owned()],
            has_agent: true,
            last_seen: Some(now),
            last_scan_at: Some(now - ChronoDuration::hours(2)),
        });
        findings.push(TenableFinding {
            asset_uuid: uuid.clone(),
            asset_name: name,
            asset_identifiers: vec![uuid],
            plugin_id: 200_000 + u64::from(i),
            plugin_name: format!("Critical Vulnerability #{i} Requiring Immediate Patching"),
            synopsis: Some("Long synopsis omitted from receipt.".to_owned()),
            cves: vec![format!("CVE-2026-{i:05}")],
            severity: TenableSeverity::Critical,
            state: TenableFindingState::Open,
            first_found: Some(now - ChronoDuration::days(45)),
            last_found: Some(now),
            last_fixed: None,
            port: Some(443),
            protocol: Some("tcp".to_owned()),
            cvss3_score_tenths: Some(98),
            cvss3_vector: None,
            vpr_score_tenths: Some(93),
        });
    }

    let settings = configured_settings(Some(7), Some(14), Some(30), None);
    let inputs = Inputs {
        deployment: Deployment::Cloud,
        observed_at: now,
        parameters: settings.parameters(),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        scans_error: None,
        assets_error: None,
        vulns_error: None,
        scans: Vec::new(),
        assets,
        findings,
    };
    let receipt = Receipt::new(inputs);
    let scanned_check = scanned_result(
        "northwind",
        &receipt.inputs,
        &receipt.scanned,
        &settings.scanned,
        now,
    );
    let sla_check = sla_result(
        "northwind",
        &receipt.inputs,
        &receipt.sla,
        &settings.sla,
        now,
    );
    verify_portable_round_trip("northwind", &scanned_check, ContractOutcome::Passed);
    verify_portable_round_trip("northwind", &sla_check, ContractOutcome::Failed);

    // Tampering with judged summary count or outcome must fail offline replay.
    let tampered_outcome = readdressed_bundle("northwind", &sla_check, |record| {
        record["outcome"] = json!("passed");
    });
    assert!(tampered_outcome.replay_judged(RULES, &JUDGES).is_err());

    let tampered_judged = readdressed_bundle("northwind", &scanned_check, |record| {
        record["judged"]["inScope"] = json!(999);
    });
    assert!(tampered_judged.replay_judged(RULES, &JUDGES).is_err());

    // Confirm SourceError coverage mapping for all variants.
    assert_eq!(
        SourceError::PermissionDenied.coverage_reason(),
        CoverageReason::MissingPermission
    );
    assert_eq!(
        SourceError::RateLimited.coverage_reason(),
        CoverageReason::RateLimit
    );
    assert_eq!(
        SourceError::PaginationGap.coverage_reason(),
        CoverageReason::PaginationGap
    );
    assert_eq!(
        SourceError::ExportFailed.coverage_reason(),
        CoverageReason::SourceUnavailable
    );
    assert_eq!(Failure::CredentialsRefused.as_str(), "credentials_refused");
}
