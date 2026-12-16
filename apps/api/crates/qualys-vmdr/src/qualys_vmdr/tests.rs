//! Unit tests for Qualys VMDR compliance rules, operator settings, vulnerability feed
//! extraction, offline receipt and portable bundle replay, tamper detection, large-fleet
//! observation bounding, and secret hygiene.

use std::time::Duration;

use tokio::time::Instant;

use super::{
    Config, collect_with_settings,
    model::QualysPlatform,
    rules::{
        CRITICAL_DAYS, HIGH_DAYS, IN_SCOPE_HOSTS, JUDGES, Outcome, RULES, RuleSettings,
        SCAN_WINDOW_DAYS, SCANNED_PARAMETERS, SLA_PARAMETERS, scanned_result, sla_result,
    },
    test_support::{FakeQualysVmdr, credential_files},
};
use crate::{
    connector_contract::{
        CheckResult, Outcome as ContractOutcome,
        portable::{self},
    },
    test_settings::{Settings, Value},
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
    if let Some(hosts) = in_scope_override {
        let names: Vec<String> = hosts.into_iter().map(str::to_owned).collect();
        scanned = scanned.with_for(
            SCANNED_PARAMETERS.parameters,
            IN_SCOPE_HOSTS.key,
            Value::Names {
                names: names.clone(),
            },
        );
        sla = sla.with_for(
            SLA_PARAMETERS.parameters,
            IN_SCOPE_HOSTS.key,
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
async fn fixture_scan_too_old_and_never_scanned_fail_scanned_and_block_sla() {
    let fake = FakeQualysVmdr::start().await;
    let (_dir, user_path, pass_path) = credential_files();
    let config = Config::with_origin_for_test(
        "northwind",
        QualysPlatform::Eu1,
        fake.origin.clone(),
        user_path,
        pass_path,
    );
    let settings = configured_settings(Some(7), Some(14), Some(30), None);

    // 1. Scan too old (30d > 7d): scanned -> Failed, sla -> InsufficientEvidence.
    fake.scan_too_old();
    let stale_run =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
    assert_eq!(stale_run.receipt.scanned.outcome, Outcome::Failed);
    assert_eq!(stale_run.receipt.scanned.stale_scan, 1);
    assert_eq!(stale_run.receipt.sla.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        stale_run.receipt.replay(),
        Some((Outcome::Failed, Outcome::InsufficientEvidence))
    );
    let stale_scanned = scanned_result(
        "northwind",
        &stale_run.receipt.inputs,
        &stale_run.receipt.scanned,
        &stale_run.scanned_settings,
        stale_run.started_at,
    );
    let stale_sla = sla_result(
        "northwind",
        &stale_run.receipt.inputs,
        &stale_run.receipt.sla,
        &stale_run.sla_settings,
        stale_run.started_at,
    );
    verify_portable_round_trip("northwind", &stale_scanned, ContractOutcome::Failed);
    verify_portable_round_trip(
        "northwind",
        &stale_sla,
        ContractOutcome::InsufficientEvidence,
    );

    // 2. Never scanned: scanned -> Failed, sla -> InsufficientEvidence.
    fake.never_scanned();
    let never_run =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
    assert_eq!(never_run.receipt.scanned.outcome, Outcome::Failed);
    assert_eq!(never_run.receipt.scanned.never_scanned, 1);
    assert_eq!(never_run.receipt.sla.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        never_run.receipt.replay(),
        Some((Outcome::Failed, Outcome::InsufficientEvidence))
    );
}
