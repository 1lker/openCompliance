//! Unit tests for Tenable VM compliance rules, operator settings, vulnerability feed extraction,
//! offline receipt and portable bundle replay, tamper detection, large-fleet trimming, and secret
//! hygiene.

use std::time::Duration;

use tokio::time::Instant;

use super::{
    Config, Deployment, collect_with_settings,
    rules::{
        AssetScanStatus, CRITICAL_DAYS, HIGH_DAYS, IN_SCOPE_ASSETS, JUDGES, Outcome, RULES,
        RuleSettings, SCAN_WINDOW_DAYS, SCANNED_PARAMETERS, SLA_PARAMETERS,
        assets_and_vulns_permission_granted, scan_complete_for_feed, scanned_result,
        scans_permission_granted, sla_result, vulnerability_feed_findings,
    },
    test_support::{
        ACCESS_KEY, ASSET_NEVER_SCANNED_UUID, ASSET_STALE_UUID, ASSET_WEB_UUID, FakeTenableVm,
        PLUGIN_TLS_LOW, RAW_PLUGIN_OUTPUT_SENTINEL, SECRET_KEY, UNKNOWN_SECRET_SENTINEL, key_files,
    },
};
use crate::{
    connector_contract::{
        CheckResult, CoverageState, Outcome as ContractOutcome,
        health::HealthState,
        portable::{self},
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
