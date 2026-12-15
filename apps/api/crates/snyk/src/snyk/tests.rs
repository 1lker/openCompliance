//! Unit tests for Snyk compliance rules, operator settings, vulnerability feed extraction,
//! offline receipt and portable bundle replay, tamper detection, large-fleet trimming, and secret
//! hygiene.

use std::{collections::HashMap, time::Duration};

use chrono::{Duration as ChronoDuration, Utc};
use open_compliance_core::{access::AccessPolicy, canonical_json::sha256_hex};
use serde_json::{Value as JsonValue, json};
use tokio::time::Instant;

use super::{
    API_TOKEN_FILE, Config, Failure, REGION, WORKSPACE, collect_with_settings,
    model::{
        DisposedVulnerability, ExpectedRepository, Inputs, OrgObservationError, Region, SnykIssue,
        SnykOrg, SnykParameters, SnykProject, SnykTarget, SourceError, VulnerabilityDisposition,
    },
    routes::{CREDENTIAL_SOURCE_HINT, PERMISSION_PURPOSES},
    rules::{
        CATALOG, CRITICAL_DAYS, HIGH_DAYS, IN_SCOPE_REPOSITORIES, JUDGES, MONITORED_PARAMETERS,
        MONITORED_RULE, Outcome, PARAMETER_INPUTS, PARAMETERS, RULES, Receipt, RepositoryStanding,
        RuleSettings, SCAN_WINDOW_DAYS, SLA_PARAMETERS, SLA_RULE, ScopeSource, assess_monitored,
        assess_sla, issues_permission_granted, monitored_result, org_permission_granted,
        projects_permission_granted, scan_complete_for_feed, sla_result, valid_in_scope_repository,
        vulnerability_feed_findings,
    },
    store::receipt_rule_decided,
    test_support::{
        API_TOKEN, FakeSnyk, IGNORE_TRAIL_ID, ISSUE_CRIT_IGNORED_ID, ISSUE_CRIT_OVERDUE_ID,
        ISSUE_CRIT_RECENT_ID, ISSUE_HIGH_OVERDUE_ID, ISSUE_LOW_CLEAN_ID, ORG_NORTHWIND_ID,
        ORG_PLATFORM_ID, PROJECT_PAYMENTS_CODE_ID, PROJECT_PAYMENTS_NPM_ID, TARGET_PAYMENTS_ID,
        TARGET_WEB_ID, UNKNOWN_SECRET_SENTINEL, token_file,
    },
};
use crate::{
    connector_contract::{
        CheckResult, CoverageReason, CoverageState, Outcome as ContractOutcome,
        health::HealthState,
        portable::{self, Bundle},
    },
    test_settings::{Settings, State, Value},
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
    let mut monitored = Settings::defaults(MONITORED_PARAMETERS.parameters);
    let mut sla = Settings::defaults(SLA_PARAMETERS.parameters);
    if let Some(days) = scan_window_days {
        monitored = monitored.with_for(
            MONITORED_PARAMETERS.parameters,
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
    if let Some(repos) = in_scope_override {
        let names: Vec<String> = repos.into_iter().map(str::to_owned).collect();
        monitored = monitored.with_for(
            MONITORED_PARAMETERS.parameters,
            IN_SCOPE_REPOSITORIES.key,
            Value::Names {
                names: names.clone(),
            },
        );
        sla = sla.with_for(
            SLA_PARAMETERS.parameters,
            IN_SCOPE_REPOSITORIES.key,
            Value::Names { names },
        );
    }
    RuleSettings { monitored, sla }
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

#[tokio::test]
async fn fixture_scanned_and_clean_passes_both_rules_and_replays() {
    let fake = FakeSnyk::start().await;
    fake.scanned_and_clean();
    let (_dir, path) = token_file();
    let config = Config::with_origin_for_test("northwind", Region::Us01, None, fake.origin, path);
    let settings = configured_settings(Some(7), Some(14), Some(30), None);

    let collected = collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &settings,
        default_test_deadline(),
    )
    .await;
    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.monitored.outcome, Outcome::Passed);
    assert_eq!(
        collected.receipt.monitored.coverage,
        CoverageState::Complete
    );
    assert_eq!(collected.receipt.monitored.in_scope_repositories, 2);
    assert_eq!(collected.receipt.monitored.monitored_recent, 2);
    assert_eq!(collected.receipt.sla.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.sla.coverage, CoverageState::Complete);
    assert_eq!(collected.receipt.sla.open_low, 1);
    assert_eq!(collected.receipt.overall_outcome(), Outcome::Passed);
    assert_eq!(
        collected.receipt.replay(),
        Some((Outcome::Passed, Outcome::Passed))
    );
    assert!(scan_complete_for_feed(
        &collected.receipt.inputs,
        collected.failure
    ));

    let mon_check = monitored_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.monitored,
        &collected.monitored_settings,
        collected.started_at,
    );
    let sla_check = sla_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.sla,
        &collected.sla_settings,
        collected.started_at,
    );
    verify_portable_round_trip("northwind", &mon_check, ContractOutcome::Passed);
    verify_portable_round_trip("northwind", &sla_check, ContractOutcome::Passed);
}

#[tokio::test]
async fn fixture_scanned_with_ignored_critical_counts_until_open_compliance_disposition() {
    let fake = FakeSnyk::start().await;
    fake.scanned_with_ignored_critical();
    let (_dir, path) = token_file();
    let config = Config::with_origin_for_test("northwind", Region::Us01, None, fake.origin, path);
    let settings = configured_settings(Some(7), Some(14), Some(30), None);

    // 1. Without an Open Compliance disposition, a Snyk ignore is informational only and the
    //    60-day-old critical finding still fails SLA without duplicating into `ignored_issues`.
    let collected = collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &settings,
        default_test_deadline(),
    )
    .await;
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.monitored.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.sla.outcome, Outcome::Failed);
    assert_eq!(collected.receipt.sla.open_critical, 1);
    assert_eq!(collected.receipt.sla.overdue_critical, 1);
    assert_eq!(collected.receipt.sla.ignored_count, 1);
    assert_eq!(collected.receipt.sla.ignored_critical, 1);
    assert_eq!(collected.receipt.sla.open_findings.len(), 1);
    assert_eq!(
        collected.receipt.sla.open_findings[0].id,
        ISSUE_CRIT_IGNORED_ID
    );
    assert!(collected.receipt.sla.open_findings[0].ignored_in_snyk);
    assert_eq!(
        collected.receipt.sla.open_findings[0].ignore_id.as_deref(),
        Some(IGNORE_TRAIL_ID)
    );
    assert!(
        collected.receipt.sla.ignored_issues.is_empty(),
        "Snyk-ignored critical finding still counted in open_findings must not duplicate into ignored_issues"
    );
    assert_eq!(
        collected.receipt.replay(),
        Some((Outcome::Passed, Outcome::Failed))
    );

    // Vulnerability feed carries `ignored_upstream = true` AND `upstream_ignore_id` so the finding
    // enters `/vulnerabilities` as open with informational Snyk ignore history and never auto-closes.
    let feed = vulnerability_feed_findings(&collected.receipt.inputs);
    assert_eq!(feed.len(), 1);
    assert!(feed[0].ignored_upstream);
    assert_eq!(feed[0].upstream_ignore_id.as_deref(), Some(IGNORE_TRAIL_ID));
    assert_eq!(
        feed[0].external_key,
        format!("snyk:{ORG_NORTHWIND_ID}:{ISSUE_CRIT_IGNORED_ID}")
    );

    let sla_check = sla_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.sla,
        &collected.sla_settings,
        collected.started_at,
    );
    verify_portable_round_trip("northwind", &sla_check, ContractOutcome::Failed);

    // 2. With an active Open Compliance `Accepted` disposition, the finding leaves SLA counts,
    //    moves to `ignored_issues` with `disposition = Some(Accepted)`, and SLA passes.
    let disposed = collect_with_settings(
        &config,
        Vec::new(),
        vec![DisposedVulnerability {
            external_key: format!("snyk:{ORG_NORTHWIND_ID}:{ISSUE_CRIT_IGNORED_ID}"),
            disposition: VulnerabilityDisposition::Accepted,
        }],
        &settings,
        default_test_deadline(),
    )
    .await;
    assert_eq!(disposed.receipt.monitored.outcome, Outcome::Passed);
    assert_eq!(disposed.receipt.sla.outcome, Outcome::Passed);
    assert_eq!(disposed.receipt.sla.open_critical, 0);
    assert_eq!(disposed.receipt.sla.overdue_critical, 0);
    assert!(disposed.receipt.sla.open_findings.is_empty());
    assert_eq!(disposed.receipt.sla.ignored_count, 1);
    assert_eq!(disposed.receipt.sla.ignored_critical, 1);
    assert_eq!(disposed.receipt.sla.ignored_issues.len(), 1);
    assert_eq!(
        disposed.receipt.sla.ignored_issues[0].disposition,
        Some(VulnerabilityDisposition::Accepted)
    );
    assert_eq!(
        disposed.receipt.sla.ignored_issues[0].ignore_id.as_deref(),
        Some(IGNORE_TRAIL_ID)
    );
    assert_eq!(
        disposed.receipt.replay(),
        Some((Outcome::Passed, Outcome::Passed))
    );
    let disposed_sla_check = sla_result(
        "northwind",
        &disposed.receipt.inputs,
        &disposed.receipt.sla,
        &disposed.sla_settings,
        disposed.started_at,
    );
    verify_portable_round_trip("northwind", &disposed_sla_check, ContractOutcome::Passed);
}

#[tokio::test]
async fn fixture_never_scanned_fails_monitored_and_leaves_sla_insufficient() {
    let fake = FakeSnyk::start().await;
    fake.never_scanned();
    let (_dir, path) = token_file();
    let config = Config::with_origin_for_test("northwind", Region::Us01, None, fake.origin, path);
    let settings = configured_settings(Some(7), Some(14), Some(30), None);

    let collected = collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &settings,
        default_test_deadline(),
    )
    .await;
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.monitored.outcome, Outcome::Failed);
    assert_eq!(
        collected.receipt.monitored.coverage,
        CoverageState::Complete
    );
    assert_eq!(collected.receipt.monitored.monitored_recent, 1);
    assert_eq!(collected.receipt.monitored.never_scanned, 2);
    // An empty finding list NEVER passes SLA when any in-scope repository is never scanned!
    assert_eq!(collected.receipt.sla.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        collected.receipt.replay(),
        Some((Outcome::Failed, Outcome::InsufficientEvidence))
    );

    let mon_check = monitored_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.monitored,
        &collected.monitored_settings,
        collected.started_at,
    );
    let sla_check = sla_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.sla,
        &collected.sla_settings,
        collected.started_at,
    );
    verify_portable_round_trip("northwind", &mon_check, ContractOutcome::Failed);
    verify_portable_round_trip(
        "northwind",
        &sla_check,
        ContractOutcome::InsufficientEvidence,
    );
}

#[tokio::test]
async fn fixture_stale_scan_is_insufficient_evidence_on_both_rules() {
    let fake = FakeSnyk::start().await;
    fake.stale_scan();
    let (_dir, path) = token_file();
    let config = Config::with_origin_for_test("northwind", Region::Us01, None, fake.origin, path);
    let settings = configured_settings(Some(7), Some(14), Some(30), None);

    let collected = collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &settings,
        default_test_deadline(),
    )
    .await;
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(
        collected.receipt.monitored.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(collected.receipt.monitored.stale_scan, 2);
    assert_eq!(collected.receipt.sla.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        collected.receipt.replay(),
        Some((Outcome::InsufficientEvidence, Outcome::InsufficientEvidence))
    );

    let mon_check = monitored_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.monitored,
        &collected.monitored_settings,
        collected.started_at,
    );
    let sla_check = sla_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.sla,
        &collected.sla_settings,
        collected.started_at,
    );
    verify_portable_round_trip(
        "northwind",
        &mon_check,
        ContractOutcome::InsufficientEvidence,
    );
    verify_portable_round_trip(
        "northwind",
        &sla_check,
        ContractOutcome::InsufficientEvidence,
    );
}

#[tokio::test]
async fn fixture_critical_and_high_past_deadline_fails_sla_and_filters_inactive_env_resolved_info()
{
    let fake = FakeSnyk::start().await;
    fake.critical_and_high_past_deadline();
    let (_dir, path) = token_file();
    let config = Config::with_origin_for_test("northwind", Region::Us01, None, fake.origin, path);
    // Scope to northwind/payments-api so monitored passes while SLA evaluates payments-api only.
    let settings = configured_settings(
        Some(7),
        Some(14),
        Some(30),
        Some(vec!["https://github.com/Northwind/Payments-API.git"]),
    );

    let collected = collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &settings,
        default_test_deadline(),
    )
    .await;
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(
        collected.receipt.monitored.scope_source,
        ScopeSource::Parameter
    );
    assert_eq!(collected.receipt.monitored.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.sla.outcome, Outcome::Failed);
    // Snyk-ignored 60-day critical counts in SLA until accepted/false-positive in Open Compliance.
    assert_eq!(collected.receipt.sla.open_critical, 3);
    assert_eq!(collected.receipt.sla.overdue_critical, 2);
    assert_eq!(collected.receipt.sla.open_high, 1);
    assert_eq!(collected.receipt.sla.overdue_high, 1);
    assert_eq!(collected.receipt.sla.ignored_count, 1);
    assert_eq!(collected.receipt.sla.open_info, 1);
    assert_eq!(collected.receipt.sla.orphan_issue_count, 0);
    // Overdue findings appear first in deterministic ordering (oldest critical first).
    assert!(collected.receipt.sla.open_findings[0].overdue);
    assert_eq!(
        collected.receipt.sla.open_findings[0].id,
        ISSUE_CRIT_IGNORED_ID
    );
    assert!(collected.receipt.sla.open_findings[0].ignored_in_snyk);
    assert_eq!(
        collected.receipt.sla.open_findings[1].id,
        ISSUE_CRIT_OVERDUE_ID
    );
    assert_eq!(
        collected.receipt.sla.open_findings[2].id,
        ISSUE_HIGH_OVERDUE_ID
    );
    assert!(!collected.receipt.sla.open_findings[3].overdue);
    assert_eq!(
        collected.receipt.sla.open_findings[3].id,
        ISSUE_CRIT_RECENT_ID
    );
    assert!(collected.receipt.sla.ignored_issues.is_empty());
    assert_eq!(
        collected.receipt.replay(),
        Some((Outcome::Passed, Outcome::Failed))
    );

    // Vulnerability feed skips info, inactive project, cloud environment, and resolved findings.
    let feed = vulnerability_feed_findings(&collected.receipt.inputs);
    assert_eq!(feed.len(), 4);
    assert!(feed.iter().all(|f| matches!(
        f.severity,
        FeedSeverity::Critical | FeedSeverity::High | FeedSeverity::Medium | FeedSeverity::Low
    )));

    let mon_check = monitored_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.monitored,
        &collected.monitored_settings,
        collected.started_at,
    );
    let sla_check = sla_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.sla,
        &collected.sla_settings,
        collected.started_at,
    );
    verify_portable_round_trip("northwind", &mon_check, ContractOutcome::Passed);
    verify_portable_round_trip("northwind", &sla_check, ContractOutcome::Failed);
}

#[tokio::test]
async fn fixtures_unreadable_listings_401_403_429_500_and_empty_orgs_classify_accurately() {
    let fake = FakeSnyk::start().await;
    let (_dir, path) = token_file();
    let config =
        Config::with_origin_for_test("northwind", Region::Eu01, None, fake.origin.clone(), path);
    let settings = configured_settings(Some(7), Some(14), Some(30), None);

    // 401 wrong region / refused token
    fake.unreadable_revoked_401();
    let revoked = collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &settings,
        default_test_deadline(),
    )
    .await;
    assert_eq!(revoked.failure, Some(Failure::TokenRefused));
    assert_eq!(revoked.health.state, HealthState::Revoked);
    assert_eq!(
        revoked.receipt.monitored.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(revoked.receipt.sla.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        revoked.receipt.monitored.coverage_reasons,
        vec![CoverageReason::SourceUnavailable]
    );
    assert_eq!(
        org_permission_granted(&revoked.receipt.inputs, revoked.failure),
        None
    );
    assert!(!scan_complete_for_feed(
        &revoked.receipt.inputs,
        revoked.failure
    ));

    // 403 missing org.project.snapshot.read on /issues while targets & projects succeed
    fake.unreadable_missing_permission_403_issues();
    let missing_perm = collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &settings,
        default_test_deadline(),
    )
    .await;
    assert_eq!(missing_perm.failure, None);
    assert_eq!(missing_perm.health.state, HealthState::Degraded);
    assert_eq!(
        missing_perm.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    assert_eq!(missing_perm.receipt.monitored.outcome, Outcome::Passed);
    assert_eq!(
        missing_perm.receipt.sla.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        missing_perm.receipt.sla.coverage_reasons,
        vec![CoverageReason::MissingPermission]
    );
    assert_eq!(
        org_permission_granted(&missing_perm.receipt.inputs, missing_perm.failure),
        Some(true)
    );
    assert_eq!(
        projects_permission_granted(&missing_perm.receipt.inputs, missing_perm.failure),
        Some(true)
    );
    assert_eq!(
        issues_permission_granted(&missing_perm.receipt.inputs, missing_perm.failure),
        Some(false)
    );
    assert!(!scan_complete_for_feed(
        &missing_perm.receipt.inputs,
        missing_perm.failure
    ));
    let sla_403 = sla_result(
        "northwind",
        &missing_perm.receipt.inputs,
        &missing_perm.receipt.sla,
        &missing_perm.sla_settings,
        missing_perm.started_at,
    );
    verify_portable_round_trip("northwind", &sla_403, ContractOutcome::InsufficientEvidence);

    // 429 rate-limited
    fake.unreadable_rate_limited_429();
    let limited = collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &settings,
        default_test_deadline(),
    )
    .await;
    assert_eq!(limited.health.state, HealthState::Degraded);
    assert_eq!(limited.health.reason, Some(CoverageReason::RateLimit));
    assert_eq!(
        limited.receipt.monitored.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(limited.receipt.sla.outcome, Outcome::InsufficientEvidence);
    assert_eq!(
        limited.receipt.sla.coverage_reasons,
        vec![CoverageReason::RateLimit]
    );

    // 500 server error
    fake.unreadable_server_error_500();
    let server_err = collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &settings,
        default_test_deadline(),
    )
    .await;
    assert_eq!(server_err.failure, Some(Failure::Unavailable));
    assert_eq!(server_err.health.state, HealthState::Degraded);
    assert_eq!(
        server_err.health.reason,
        Some(CoverageReason::SourceUnavailable)
    );
    assert_eq!(
        server_err.receipt.monitored.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        server_err.receipt.sla.outcome,
        Outcome::InsufficientEvidence
    );

    // Empty organizations list: never pass on empty!
    fake.empty_orgs();
    let empty = collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &settings,
        default_test_deadline(),
    )
    .await;
    assert_eq!(empty.failure, None);
    assert_eq!(empty.health.state, HealthState::Verified);
    assert_eq!(
        empty.receipt.monitored.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(empty.receipt.sla.outcome, Outcome::InsufficientEvidence);
    assert!(!scan_complete_for_feed(
        &empty.receipt.inputs,
        empty.failure
    ));
}

#[tokio::test]
async fn fixture_multi_org_partial_failure_still_fails_known_overdue_critical() {
    let fake = FakeSnyk::start().await;
    fake.multi_org_partial_failure();
    let (_dir, path) = token_file();
    let config = Config::with_origin_for_test("northwind", Region::Us01, None, fake.origin, path);
    let settings = configured_settings(Some(7), Some(14), Some(30), None);

    let collected = collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &settings,
        default_test_deadline(),
    )
    .await;
    assert_eq!(collected.health.state, HealthState::Degraded);
    assert_eq!(
        collected.health.reason,
        Some(CoverageReason::MissingPermission)
    );
    // Org 1 and Org 2 targets & projects both succeeded -> monitored passes.
    assert_eq!(collected.receipt.monitored.outcome, Outcome::Passed);
    // Org 1 had an overdue critical while Org 2 got 403 on /issues -> SLA MUST fail with Partial!
    assert_eq!(collected.receipt.sla.outcome, Outcome::Failed);
    assert_eq!(collected.receipt.sla.coverage, CoverageState::Partial);
    assert_eq!(
        collected.receipt.sla.coverage_reasons,
        vec![CoverageReason::MissingPermission]
    );
    // Incomplete multi-org scan MUST NOT allow auto-closure in vulnerabilities register.
    assert!(!scan_complete_for_feed(
        &collected.receipt.inputs,
        collected.failure
    ));

    let sla_check = sla_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.sla,
        &collected.sla_settings,
        collected.started_at,
    );
    verify_portable_round_trip("northwind", &sla_check, ContractOutcome::Failed);
}

#[tokio::test]
async fn operator_settings_unset_state_none_vs_unset_and_validation_work_accurately() {
    let fake = FakeSnyk::start().await;
    fake.scanned_and_clean();
    let (_dir, path) = token_file();
    let config =
        Config::with_origin_for_test("northwind", Region::Us01, None, fake.origin.clone(), path);

    // 1. All settings unset -> SettingNotSet with blocking_settings = ["scan_window_days"].
    let all_unset = RuleSettings::defaults();
    let collected_unset = collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &all_unset,
        default_test_deadline(),
    )
    .await;
    assert_eq!(
        collected_unset.receipt.monitored.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        collected_unset.receipt.monitored.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );
    assert_eq!(
        collected_unset.receipt.monitored.missing_parameters,
        vec!["scan_window_days"]
    );
    let mon_unset_check = monitored_result(
        "northwind",
        &collected_unset.receipt.inputs,
        &collected_unset.receipt.monitored,
        &collected_unset.monitored_settings,
        collected_unset.started_at,
    );
    assert_eq!(mon_unset_check.blocking_settings(), ["scan_window_days"]);
    verify_portable_round_trip(
        "northwind",
        &mon_unset_check,
        ContractOutcome::InsufficientEvidence,
    );

    // 2. scan_window_days set, critical_days/high_days unset on clean 0-critical/0-high scan -> Passes!
    let clean_no_deadlines = configured_settings(Some(7), None, None, None);
    let clean = collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &clean_no_deadlines,
        default_test_deadline(),
    )
    .await;
    assert_eq!(clean.receipt.monitored.outcome, Outcome::Passed);
    assert_eq!(clean.receipt.sla.outcome, Outcome::Passed);

    // 3. State::None (operator confirmed empty override list) defers to SCM/Snyk target discovery!
    let mut confirmed_empty = configured_settings(Some(7), None, None, None);
    confirmed_empty.monitored = confirmed_empty.monitored.with_for(
        MONITORED_PARAMETERS.parameters,
        IN_SCOPE_REPOSITORIES.key,
        Value::Names { names: Vec::new() },
    );
    confirmed_empty.sla = confirmed_empty.sla.with_for(
        SLA_PARAMETERS.parameters,
        IN_SCOPE_REPOSITORIES.key,
        Value::Names { names: Vec::new() },
    );
    assert_eq!(
        confirmed_empty
            .monitored
            .get(IN_SCOPE_REPOSITORIES.key)
            .unwrap()
            .state,
        State::None
    );
    let deferred = collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &confirmed_empty,
        default_test_deadline(),
    )
    .await;
    assert_eq!(
        deferred.receipt.monitored.scope_source,
        ScopeSource::SnykTargets
    );
    assert_eq!(deferred.receipt.monitored.in_scope_repositories, 2);
    assert_eq!(deferred.receipt.monitored.outcome, Outcome::Passed);

    // 4. Open critical finding with critical_days unset -> SettingNotSet blocking ["critical_days"].
    fake.critical_and_high_past_deadline();
    let unset_critical = configured_settings(
        Some(7),
        None,
        Some(60),
        Some(vec!["northwind/payments-api"]),
    );
    let blocked_crit = collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &unset_critical,
        default_test_deadline(),
    )
    .await;
    assert_eq!(
        blocked_crit.receipt.sla.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        blocked_crit.receipt.sla.coverage_reasons,
        vec![CoverageReason::SettingNotSet]
    );
    assert_eq!(
        blocked_crit.receipt.sla.missing_parameters,
        vec!["critical_days"]
    );
    let sla_blocked = sla_result(
        "northwind",
        &blocked_crit.receipt.inputs,
        &blocked_crit.receipt.sla,
        &blocked_crit.sla_settings,
        blocked_crit.started_at,
    );
    assert_eq!(sla_blocked.blocking_settings(), ["critical_days"]);
    verify_portable_round_trip(
        "northwind",
        &sla_blocked,
        ContractOutcome::InsufficientEvidence,
    );

    // 5. Parameter::accepts refuses 0 days and invalid repository strings.
    for param in [SCAN_WINDOW_DAYS, CRITICAL_DAYS, HIGH_DAYS] {
        assert!(!param.accepts(&Value::Days { days: 0 }));
        assert!(param.accepts(&Value::Days { days: 1 }));
        assert!(param.accepts(&Value::Days { days: 30 }));
    }
    assert!(valid_in_scope_repository("northwind/payments-api"));
    assert!(valid_in_scope_repository(
        "https://dev.azure.com/Northwind/Core/_git/Payments"
    ));
    assert!(!valid_in_scope_repository(""));
    assert!(!valid_in_scope_repository("single-word"));
    assert!(!valid_in_scope_repository("northwind/bad\nrepo"));
    assert!(!valid_in_scope_repository(&format!(
        "northwind/{}",
        "a".repeat(260)
    )));
}

#[test]
fn edge_cases_future_clock_skew_orphan_project_and_scm_expected_repo_missing() {
    let now = Utc::now();
    // Future-skewed timestamps must clamp cleanly to 0 age without panic or false overdue.
    let future_inputs = Inputs {
        refused_scms: Vec::new(),
        region: Region::Us01,
        configured_org_id: None,
        observed_at: now,
        parameters: SnykParameters::uniform(Some(7), Some(14), Some(30), Vec::new()),
        expected_repositories: vec![ExpectedRepository {
            provider: "github".to_owned(),
            canonical_slug: "northwind/payments-api".to_owned(),
            display_name: "northwind/payments-api".to_owned(),
            web_url: Some("https://github.com/northwind/payments-api".to_owned()),
            host: Some("github.com".to_owned()),
            base_path: None,
        }],
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        orgs_error: None,
        orgs: vec![SnykOrg {
            id: ORG_NORTHWIND_ID.to_owned(),
            name: "Northwind".to_owned(),
            slug: Some("northwind".to_owned()),
            group_id: None,
            is_personal: false,
        }],
        targets: vec![SnykTarget {
            id: TARGET_PAYMENTS_ID.to_owned(),
            org_id: ORG_NORTHWIND_ID.to_owned(),
            display_name: "northwind/payments-api".to_owned(),
            url: Some("https://github.com/northwind/payments-api".to_owned()),
            is_private: true,
            integration_type: Some("github-cloud-app".to_owned()),
            created_at: Some(now - ChronoDuration::days(10)),
        }],
        projects: vec![SnykProject {
            id: PROJECT_PAYMENTS_NPM_ID.to_owned(),
            org_id: ORG_NORTHWIND_ID.to_owned(),
            target_id: Some(TARGET_PAYMENTS_ID.to_owned()),
            name: "northwind/payments-api:package.json".to_owned(),
            status: "active".to_owned(),
            project_type: Some("npm".to_owned()),
            origin: Some("github-cloud-app".to_owned()),
            target_file: Some("package.json".to_owned()),
            target_reference: Some("main".to_owned()),
            recurring_test_frequency: Some("daily".to_owned()),
            created_at: Some(now - ChronoDuration::days(10)),
            // 5 minutes in the future due to clock skew
            last_scanned_at: Some(now + ChronoDuration::minutes(5)),
            issue_counts_updated_at: Some(now + ChronoDuration::minutes(5)),
            dependency_total_updated_at: None,
            cli_monitored_at: None,
        }],
        issues: vec![SnykIssue {
            id: "44444444-2222-4333-8444-555555555599".to_owned(),
            org_id: ORG_NORTHWIND_ID.to_owned(),
            key: "SNYK-JS-FUTURE-1".to_owned(),
            title: "Future skewed issue".to_owned(),
            description: None,
            issue_type: Some("package_vulnerability".to_owned()),
            effective_severity_level: "critical".to_owned(),
            status: "open".to_owned(),
            ignored: false,
            ignore_id: None,
            created_at: now + ChronoDuration::minutes(10),
            updated_at: None,
            project_status: Some("active".to_owned()),
            scan_item_id: PROJECT_PAYMENTS_NPM_ID.to_owned(),
            scan_item_type: "project".to_owned(),
            problems: Vec::new(),
            severities: Vec::new(),
            fix_available: false,
        }],
        org_errors: Vec::new(),
    };
    let monitored = assess_monitored(&future_inputs);
    let sla = assess_sla(&future_inputs);
    assert_eq!(monitored.outcome, Outcome::Passed);
    assert_eq!(sla.outcome, Outcome::Passed);
    assert_eq!(sla.open_findings[0].age_days, 0);
    assert!(!sla.open_findings[0].overdue);

    // Orphan project ID on an issue MUST record PaginationGap, disable feed auto-closure, and
    // never falsely pass SLA!
    let mut orphan_inputs = future_inputs.clone();
    orphan_inputs.issues[0].scan_item_id = "99999999-2222-4333-8444-555555555599".to_owned();
    let orphan_sla = assess_sla(&orphan_inputs);
    assert_eq!(orphan_sla.outcome, Outcome::InsufficientEvidence);
    assert_eq!(orphan_sla.orphan_issue_count, 1);
    assert_eq!(orphan_sla.coverage, CoverageState::Partial);
    assert_eq!(
        orphan_sla.coverage_reasons,
        vec![CoverageReason::PaginationGap]
    );
    assert!(orphan_inputs.all_listings_complete());
    assert!(
        !scan_complete_for_feed(&orphan_inputs, None),
        "orphan active-project issue must block complete-scan vulnerability auto-closure"
    );

    // Orphan target ID on an active project referenced by an open issue must also disable feed
    // auto-closure.
    let mut orphan_target_inputs = future_inputs.clone();
    orphan_target_inputs.projects[0].target_id = None;
    let orphan_target_sla = assess_sla(&orphan_target_inputs);
    assert_eq!(orphan_target_sla.orphan_issue_count, 1);
    assert!(!scan_complete_for_feed(&orphan_target_inputs, None));

    // Missing expected SCM repo fails Monitored as NeverScanned.
    let mut missing_scm = future_inputs;
    missing_scm.expected_repositories.push(ExpectedRepository {
        provider: "gitlab".to_owned(),
        canonical_slug: "northwind/untracked-service".to_owned(),
        display_name: "northwind/untracked-service".to_owned(),
        web_url: Some("https://gitlab.com/northwind/untracked-service".to_owned()),
        host: Some("gitlab.com".to_owned()),
        base_path: None,
    });
    let mon_missing = assess_monitored(&missing_scm);
    assert_eq!(mon_missing.outcome, Outcome::Failed);
    assert_eq!(mon_missing.never_scanned, 1);
    assert!(mon_missing.repositories.iter().any(|r| {
        r.canonical_key == "northwind/untracked-service"
            && r.standing == RepositoryStanding::NeverScanned
    }));
}

#[tokio::test]
async fn replay_rejects_tampering_and_large_fleets_stay_under_64kib_with_failing_first() {
    let fake = FakeSnyk::start().await;
    fake.scanned_and_clean();
    let (_dir, path) = token_file();
    let config = Config::with_origin_for_test("northwind", Region::Us01, None, fake.origin, path);
    let settings = configured_settings(Some(7), Some(14), Some(30), None);
    let collected = collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &settings,
        default_test_deadline(),
    )
    .await;

    // Tampered receipt rule version returns None.
    let mut bad_receipt = collected.receipt.clone();
    bad_receipt.sla_rule_version = "snyk.critical-high-within-sla@99".to_owned();
    assert_eq!(bad_receipt.replay(), None);

    // Tampered portable bundles are rejected by Bundle::replay_judged.
    let sla_check = sla_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.sla,
        &collected.sla_settings,
        collected.started_at,
    );
    let forged_outcome = readdressed_bundle("northwind", &sla_check, |doc| {
        doc["outcome"] = json!("failed");
    });
    assert!(forged_outcome.replay_judged(RULES, &JUDGES).is_err());

    let forged_judged = readdressed_bundle("northwind", &sla_check, |doc| {
        doc["judged"]["openCritical"] = json!(5);
    });
    assert!(forged_judged.replay_judged(RULES, &JUDGES).is_err());

    let forged_settings = readdressed_bundle("northwind", &sla_check, |doc| {
        doc["settings"][3]["state"] = json!("operator");
        doc["settings"][3]["value"] = json!({"kind": "names", "names": ["northwind/other-repo"]});
    });
    assert!(forged_settings.replay_judged(RULES, &JUDGES).is_err());

    // Large fleet: 190 repositories with wide names and 189 overdue critical findings MUST trim
    // under 64 KiB, prioritize failing observations, and replay cleanly offline!
    const LARGE_FLEET: u32 = 190;
    const LAST_REPO_IDX: u32 = LARGE_FLEET - 1;
    let now = Utc::now();
    let mut targets = Vec::with_capacity(LARGE_FLEET as usize);
    let mut projects = Vec::with_capacity(LARGE_FLEET as usize);
    let mut issues = Vec::with_capacity(LARGE_FLEET as usize);
    for idx in 0..LARGE_FLEET {
        let target_id = format!("22222222-2222-4333-8444-{idx:012}");
        let project_id = format!("33333333-2222-4333-8444-{idx:012}");
        let repo_name = format!(
            "northwind/platform-service-component-repository-module-boundary-payload-service-{idx:04}"
        );
        targets.push(SnykTarget {
            id: target_id.clone(),
            org_id: ORG_NORTHWIND_ID.to_owned(),
            display_name: repo_name.clone(),
            url: Some(format!("https://github.com/{repo_name}")),
            is_private: true,
            integration_type: Some("github-cloud-app".to_owned()),
            created_at: Some(now - ChronoDuration::days(60)),
        });
        // Make the last repository never scanned (inactive) so failing priority is proven even at end!
        projects.push(SnykProject {
            id: project_id.clone(),
            org_id: ORG_NORTHWIND_ID.to_owned(),
            target_id: Some(target_id),
            name: format!("{repo_name}:package.json"),
            status: if idx == LAST_REPO_IDX {
                "inactive"
            } else {
                "active"
            }
            .to_owned(),
            project_type: Some("npm".to_owned()),
            origin: Some("github-cloud-app".to_owned()),
            target_file: Some("package.json".to_owned()),
            target_reference: Some("main".to_owned()),
            recurring_test_frequency: Some("daily".to_owned()),
            created_at: Some(now - ChronoDuration::days(60)),
            last_scanned_at: Some(now - ChronoDuration::hours(2)),
            issue_counts_updated_at: Some(now - ChronoDuration::hours(2)),
            dependency_total_updated_at: None,
            cli_monitored_at: None,
        });
        if idx < LAST_REPO_IDX {
            issues.push(SnykIssue {
                id: format!("44444444-2222-4333-8444-{idx:012}"),
                org_id: ORG_NORTHWIND_ID.to_owned(),
                key: format!("SNYK-JS-LARGE-{idx:04}"),
                title: format!(
                    "Large-fleet vulnerability finding #{idx:04} with detailed remediation guidance and service context"
                ),
                description: Some("Detailed synthetic description.".to_owned()),
                issue_type: Some("package_vulnerability".to_owned()),
                effective_severity_level: "critical".to_owned(),
                status: "open".to_owned(),
                ignored: false,
                ignore_id: None,
                created_at: now - ChronoDuration::days(45),
                updated_at: Some(now),
                project_status: Some("active".to_owned()),
                scan_item_id: project_id,
                scan_item_type: "project".to_owned(),
                problems: Vec::new(),
                severities: Vec::new(),
                fix_available: true,
            });
        }
    }
    let large_inputs = Inputs {
        refused_scms: Vec::new(),
        region: Region::Us01,
        configured_org_id: None,
        observed_at: now,
        parameters: settings.parameters(),
        expected_repositories: Vec::new(),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        orgs_error: None,
        orgs: vec![SnykOrg {
            id: ORG_NORTHWIND_ID.to_owned(),
            name: "Northwind".to_owned(),
            slug: Some("northwind".to_owned()),
            group_id: None,
            is_personal: false,
        }],
        targets,
        projects,
        issues,
        org_errors: Vec::new(),
    };
    let large_receipt = Receipt::new(large_inputs);
    assert_eq!(large_receipt.monitored.outcome, Outcome::Failed);
    assert_eq!(large_receipt.sla.outcome, Outcome::Failed);

    let large_mon = monitored_result(
        "northwind",
        &large_receipt.inputs,
        &large_receipt.monitored,
        &settings.monitored,
        now,
    );
    let large_sla = sla_result(
        "northwind",
        &large_receipt.inputs,
        &large_receipt.sla,
        &settings.sla,
        now,
    );
    verify_portable_round_trip("northwind", &large_mon, ContractOutcome::Failed);
    verify_portable_round_trip("northwind", &large_sla, ContractOutcome::Failed);
    let last_repo_suffix = format!("service-{LAST_REPO_IDX:04}");
    assert!(
        large_mon
            .observations()
            .iter()
            .any(|obs| obs.label.contains(&last_repo_suffix)),
        "failing repository must be prioritized ahead of passing repositories when trimmed"
    );
    assert!(
        large_mon
            .observations()
            .iter()
            .any(|obs| obs.key == "repositories-not-listed")
    );
    assert!(
        large_sla
            .observations()
            .iter()
            .any(|obs| obs.key == "findings-not-listed")
    );
}

#[tokio::test]
async fn zero_secret_leakage_and_catalog_hygiene() {
    let fake = FakeSnyk::start().await;
    fake.critical_and_high_past_deadline();
    let (_dir, path) = token_file();
    let path_str = path.display().to_string();
    let config = Config::with_origin_for_test("northwind", Region::Us01, None, fake.origin, path);
    let settings = configured_settings(Some(7), Some(14), Some(30), None);
    let collected = collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &settings,
        default_test_deadline(),
    )
    .await;

    let receipt_json = serde_json::to_string(&collected.receipt).unwrap();
    let mon_json = serde_json::to_string(
        &portable::export(
            "northwind",
            &monitored_result(
                "northwind",
                &collected.receipt.inputs,
                &collected.receipt.monitored,
                &collected.monitored_settings,
                collected.started_at,
            ),
        )
        .unwrap(),
    )
    .unwrap();
    let sla_json = serde_json::to_string(
        &portable::export(
            "northwind",
            &sla_result(
                "northwind",
                &collected.receipt.inputs,
                &collected.receipt.sla,
                &collected.sla_settings,
                collected.started_at,
            ),
        )
        .unwrap(),
    )
    .unwrap();
    let feed_debug = format!(
        "{:?}",
        vulnerability_feed_findings(&collected.receipt.inputs)
    );
    let config_debug = format!("{config:?}");

    for payload in [
        receipt_json.as_str(),
        mon_json.as_str(),
        sla_json.as_str(),
        feed_debug.as_str(),
        config_debug.as_str(),
        CREDENTIAL_SOURCE_HINT,
    ] {
        assert!(!payload.contains(API_TOKEN), "API token leaked into output");
        assert!(
            !payload.contains(UNKNOWN_SECRET_SENTINEL),
            "unknown JSON sentinel leaked into output"
        );
        assert!(
            !payload.contains(&path_str),
            "server token file path leaked into output"
        );
    }

    // Catalog hygiene: Sentence 1 of `checks` is plain English without raw API paths.
    assert_eq!(CATALOG.len(), RULES.len());
    assert_eq!(PARAMETERS.len(), 2);
    assert_eq!(PARAMETER_INPUTS.len(), 4);
    assert_eq!(CATALOG[0].rule.id, MONITORED_RULE.id);
    assert_eq!(CATALOG[1].rule.id, SLA_RULE.id);
    for entry in CATALOG {
        let first_sentence = entry.versions[0].checks.split(". ").next().unwrap_or("");
        assert!(
            !first_sentence.contains("GET /"),
            "first sentence of `checks` must stay plain English without raw API paths: {first_sentence}"
        );
    }

    // Permissions setup text names all 3 permission codes and keeps purposes plain English
    // without raw HTTP verbs/paths, environment variables, or server-file references.
    let combined_purposes: String = PERMISSION_PURPOSES
        .iter()
        .map(|(perm, purpose)| format!("{perm}: {purpose}"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(combined_purposes.contains("org.read"));
    assert!(combined_purposes.contains("org.project.read"));
    assert!(combined_purposes.contains("org.project.snapshot.read"));
    for (_, purpose) in PERMISSION_PURPOSES {
        assert!(
            !purpose.contains("GET /") && !purpose.contains("OPEN_COMPLIANCE_"),
            "permission purpose must stay plain English without raw REST paths or env vars: {purpose}"
        );
    }
    assert!(
        !CREDENTIAL_SOURCE_HINT.contains("OPEN_COMPLIANCE_")
            && !CREDENTIAL_SOURCE_HINT.contains("file on the server"),
        "credential source hint must not leak env var or server file phrasing: {CREDENTIAL_SOURCE_HINT}"
    );
}

#[tokio::test]
async fn empty_orgs_with_scm_or_override_repos_stays_insufficient_evidence_and_replays() {
    let fake = FakeSnyk::start().await;
    fake.empty_orgs();
    let (_dir, path) = token_file();
    let config = Config::with_origin_for_test("northwind", Region::Us01, None, fake.origin, path);

    let scm_repos = vec![ExpectedRepository {
        provider: "github".to_owned(),
        canonical_slug: "northwind/payments-api".to_owned(),
        display_name: "Northwind/Payments-API".to_owned(),
        web_url: Some("https://github.com/Northwind/Payments-API".to_owned()),
        host: Some("github.com".to_owned()),
        base_path: None,
    }];

    for (label, expected, settings) in [
        (
            "scm_with_window",
            scm_repos.clone(),
            configured_settings(Some(7), Some(14), Some(30), None),
        ),
        (
            "scm_without_window",
            scm_repos,
            configured_settings(None, None, None, None),
        ),
        (
            "override_with_window",
            Vec::new(),
            configured_settings(
                Some(7),
                Some(14),
                Some(30),
                Some(vec!["northwind/payments-api"]),
            ),
        ),
    ] {
        let collected = collect_with_settings(
            &config,
            expected,
            Vec::new(),
            &settings,
            default_test_deadline(),
        )
        .await;
        assert_eq!(collected.failure, None, "{label}");
        assert!(collected.receipt.inputs.orgs.is_empty(), "{label}");
        assert!(!collected.receipt.inputs.targets_complete(), "{label}");
        assert!(!collected.receipt.inputs.projects_complete(), "{label}");
        assert!(!collected.receipt.inputs.issues_complete(), "{label}");
        assert!(
            !scan_complete_for_feed(&collected.receipt.inputs, collected.failure),
            "{label}"
        );
        assert_eq!(
            collected.receipt.monitored.outcome,
            Outcome::InsufficientEvidence,
            "{label}: zero accessible orgs must never fail as NeverScanned"
        );
        assert_eq!(collected.receipt.monitored.never_scanned, 0, "{label}");
        assert_eq!(collected.receipt.monitored.not_decided, 1, "{label}");
        assert_eq!(
            collected.receipt.monitored.repositories[0].standing,
            RepositoryStanding::NotDecided,
            "{label}"
        );
        assert_eq!(
            collected.receipt.sla.outcome,
            Outcome::InsufficientEvidence,
            "{label}"
        );
        assert_eq!(
            collected.receipt.replay(),
            Some((Outcome::InsufficientEvidence, Outcome::InsufficientEvidence)),
            "{label}"
        );

        let mon_check = monitored_result(
            "northwind",
            &collected.receipt.inputs,
            &collected.receipt.monitored,
            &collected.monitored_settings,
            collected.started_at,
        );
        let sla_check = sla_result(
            "northwind",
            &collected.receipt.inputs,
            &collected.receipt.sla,
            &collected.sla_settings,
            collected.started_at,
        );
        verify_portable_round_trip(
            "northwind",
            &mon_check,
            ContractOutcome::InsufficientEvidence,
        );
        verify_portable_round_trip(
            "northwind",
            &sla_check,
            ContractOutcome::InsufficientEvidence,
        );
    }
}

#[test]
fn a_refused_scm_connector_leaves_the_scope_incomplete_so_neither_check_passes() {
    let now = Utc::now();
    let fresh = now - ChronoDuration::hours(2);
    let settings = configured_settings(Some(7), Some(14), Some(30), None);
    let inputs = |expected: bool, refused: &[&str]| Inputs {
        refused_scms: refused.iter().map(|scm| (*scm).to_owned()).collect(),
        region: Region::Us01,
        configured_org_id: None,
        observed_at: now,
        parameters: settings.parameters(),
        expected_repositories: if expected {
            vec![ExpectedRepository {
                provider: "github".to_owned(),
                canonical_slug: "northwind/payments-api".to_owned(),
                display_name: "Northwind/Payments-API".to_owned(),
                web_url: Some("https://github.com/Northwind/Payments-API".to_owned()),
                host: Some("github.com".to_owned()),
                base_path: None,
            }]
        } else {
            Vec::new()
        },
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        orgs_error: None,
        orgs: vec![minimal_org()],
        targets: vec![SnykTarget {
            id: TARGET_PAYMENTS_ID.to_owned(),
            org_id: ORG_NORTHWIND_ID.to_owned(),
            display_name: "Northwind/Payments-API".to_owned(),
            url: Some("https://github.com/Northwind/Payments-API".to_owned()),
            is_private: true,
            integration_type: Some("github-cloud-app".to_owned()),
            created_at: Some(fresh),
        }],
        projects: vec![minimal_project(
            PROJECT_PAYMENTS_NPM_ID,
            TARGET_PAYMENTS_ID,
            "Northwind/Payments-API:package.json",
            "active",
            Some(fresh),
        )],
        issues: Vec::new(),
        org_errors: Vec::new(),
    };

    // Healthy: scope from the connected SCM connectors, or from Snyk's own targets.
    for (expected, source) in [
        (true, ScopeSource::ScmConnectors),
        (false, ScopeSource::SnykTargets),
    ] {
        let healthy = Receipt::new(inputs(expected, &[]));
        assert_eq!(healthy.monitored.scope_source, source);
        assert_eq!(healthy.monitored.outcome, Outcome::Passed, "{source:?}");
        assert_eq!(healthy.sla.outcome, Outcome::Passed, "{source:?}");

        // A refused connector's repositories are missing from either scope, so neither check may
        // pass, and the reason names the connector.
        let refused = Receipt::new(inputs(expected, &["gitlab"]));
        assert_eq!(refused.monitored.scope_source, source);
        assert_eq!(
            refused.monitored.outcome,
            Outcome::InsufficientEvidence,
            "{source:?}"
        );
        assert_eq!(refused.sla.outcome, Outcome::InsufficientEvidence);
        for reason in [&refused.monitored.reason, &refused.sla.reason] {
            assert!(
                reason.contains("GitLab") && reason.contains("refused"),
                "{reason}"
            );
        }
        assert_eq!(
            refused.replay(),
            Some((Outcome::InsufficientEvidence, Outcome::InsufficientEvidence))
        );
        assert_eq!(
            serde_json::to_value(&refused.inputs).unwrap()["refusedScms"],
            json!(["gitlab"])
        );
        let monitored = monitored_result(
            "northwind",
            &refused.inputs,
            &refused.monitored,
            &settings.monitored,
            now,
        );
        verify_portable_round_trip(
            "northwind",
            &monitored,
            ContractOutcome::InsufficientEvidence,
        );
        let sla = sla_result(
            "northwind",
            &refused.inputs,
            &refused.sla,
            &settings.sla,
            now,
        );
        verify_portable_round_trip("northwind", &sla, ContractOutcome::InsufficientEvidence);
    }

    // A decided failure stays a failure.
    let mut never_scanned = inputs(true, &["gitlab"]);
    never_scanned.projects.clear();
    assert_eq!(
        Receipt::new(never_scanned).monitored.outcome,
        Outcome::Failed
    );

    // A known overdue finding fails the remediation check, whatever connector was refused.
    for refused in [&["github"][..], &["azure_devops", "bitbucket"][..]] {
        let mut overdue = inputs(true, refused);
        overdue.issues = vec![minimal_issue(
            "overdue-critical",
            "critical",
            Some("package_vulnerability"),
            false,
            None,
            now - ChronoDuration::days(45),
            PROJECT_PAYMENTS_NPM_ID,
        )];
        let overdue = Receipt::new(overdue);
        assert_eq!(overdue.sla.outcome, Outcome::Failed, "{refused:?}");
        assert_eq!(
            overdue.monitored.outcome,
            Outcome::InsufficientEvidence,
            "{refused:?}"
        );
    }

    // The reason names every refused connector as a person knows it, never by its id.
    let all = Receipt::new(inputs(
        true,
        &["github", "azure_devops", "bitbucket", "gitlab"],
    ));
    for reason in [&all.monitored.reason, &all.sla.reason] {
        assert!(
            reason.contains("GitHub, Azure DevOps, Bitbucket Cloud, GitLab"),
            "{reason}"
        );
        assert!(!reason.contains("azure_devops"), "{reason}");
    }

    // The operator's own repository list does not depend on the connectors.
    let override_settings = configured_settings(
        Some(7),
        Some(14),
        Some(30),
        Some(vec!["northwind/payments-api"]),
    );
    let mut listed = inputs(true, &["gitlab"]);
    listed.parameters = override_settings.parameters();
    let listed = Receipt::new(listed);
    assert_eq!(listed.monitored.scope_source, ScopeSource::Parameter);
    assert_eq!(listed.monitored.outcome, Outcome::Passed);
    assert_eq!(listed.sla.outcome, Outcome::Passed);
}

#[test]
fn multi_org_empty_target_stays_not_decided_when_another_org_targets_or_orgs_failed() {
    let now = Utc::now();
    let settings = configured_settings(Some(7), Some(14), Some(30), None);
    let base_inputs = Inputs {
        refused_scms: Vec::new(),
        region: Region::Us01,
        configured_org_id: None,
        observed_at: now,
        parameters: settings.parameters(),
        expected_repositories: vec![ExpectedRepository {
            provider: "github".to_owned(),
            canonical_slug: "northwind/payments-api".to_owned(),
            display_name: "Northwind/Payments-API".to_owned(),
            web_url: Some("https://github.com/Northwind/Payments-API".to_owned()),
            host: Some("github.com".to_owned()),
            base_path: None,
        }],
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        orgs_error: None,
        orgs: vec![
            SnykOrg {
                id: ORG_NORTHWIND_ID.to_owned(),
                name: "Northwind".to_owned(),
                slug: Some("northwind".to_owned()),
                group_id: None,
                is_personal: false,
            },
            SnykOrg {
                id: ORG_PLATFORM_ID.to_owned(),
                name: "Platform".to_owned(),
                slug: Some("platform".to_owned()),
                group_id: None,
                is_personal: false,
            },
        ],
        targets: vec![SnykTarget {
            id: TARGET_PAYMENTS_ID.to_owned(),
            org_id: ORG_NORTHWIND_ID.to_owned(),
            display_name: "Northwind/Payments-API".to_owned(),
            url: Some("https://github.com/Northwind/Payments-API".to_owned()),
            is_private: true,
            integration_type: Some("github-cloud-app".to_owned()),
            created_at: Some(now - ChronoDuration::days(30)),
        }],
        projects: Vec::new(),
        issues: Vec::new(),
        org_errors: vec![OrgObservationError {
            org_id: ORG_PLATFORM_ID.to_owned(),
            targets_error: Some(SourceError::RateLimited),
            projects_error: None,
            issues_error: None,
        }],
    };

    // Case 1: Org A has empty target (projects_error: None), Org B has targets_error = RateLimited.
    let receipt_targets_err = Receipt::new(base_inputs.clone());
    assert_eq!(
        receipt_targets_err.monitored.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(receipt_targets_err.monitored.never_scanned, 0);
    assert_eq!(receipt_targets_err.monitored.not_decided, 1);
    assert_eq!(
        receipt_targets_err.monitored.repositories[0].standing,
        RepositoryStanding::NotDecided
    );
    assert_eq!(
        receipt_targets_err.sla.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        receipt_targets_err.replay(),
        Some((Outcome::InsufficientEvidence, Outcome::InsufficientEvidence))
    );
    let mon_check = monitored_result(
        "northwind",
        &receipt_targets_err.inputs,
        &receipt_targets_err.monitored,
        &settings.monitored,
        now,
    );
    let sla_check = sla_result(
        "northwind",
        &receipt_targets_err.inputs,
        &receipt_targets_err.sla,
        &settings.sla,
        now,
    );
    verify_portable_round_trip(
        "northwind",
        &mon_check,
        ContractOutcome::InsufficientEvidence,
    );
    verify_portable_round_trip(
        "northwind",
        &sla_check,
        ContractOutcome::InsufficientEvidence,
    );

    // Case 2: Page 2 of `/orgs` failed (`orgs_error = PaginationGap`), so another org may hold an
    // active project for the same repository.
    let mut orgs_gap = base_inputs;
    orgs_gap.orgs_error = Some(SourceError::PaginationGap);
    orgs_gap.org_errors.clear();
    let receipt_orgs_gap = Receipt::new(orgs_gap);
    assert_eq!(
        receipt_orgs_gap.monitored.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(receipt_orgs_gap.monitored.never_scanned, 0);
    assert_eq!(receipt_orgs_gap.monitored.not_decided, 1);
    assert_eq!(
        receipt_orgs_gap.monitored.repositories[0].standing,
        RepositoryStanding::NotDecided
    );
    let mon_gap = monitored_result(
        "northwind",
        &receipt_orgs_gap.inputs,
        &receipt_orgs_gap.monitored,
        &settings.monitored,
        now,
    );
    verify_portable_round_trip("northwind", &mon_gap, ContractOutcome::InsufficientEvidence);
}

#[tokio::test]
async fn forged_portable_bundle_with_in_scope_override_count_mismatch_is_rejected() {
    let fake = FakeSnyk::start().await;
    fake.scanned_and_clean();
    let (_dir, path) = token_file();
    let config = Config::with_origin_for_test("northwind", Region::Us01, None, fake.origin, path);
    let settings = configured_settings(
        Some(7),
        Some(14),
        Some(30),
        Some(vec!["northwind/payments-api", "northwind/web-app"]),
    );
    let collected = collect_with_settings(
        &config,
        Vec::new(),
        Vec::new(),
        &settings,
        default_test_deadline(),
    )
    .await;
    assert_eq!(collected.receipt.monitored.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.monitored.in_scope_repositories, 2);
    assert_eq!(collected.receipt.sla.outcome, Outcome::Passed);

    let mon_check = monitored_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.monitored,
        &collected.monitored_settings,
        collected.started_at,
    );
    let sla_check = sla_result(
        "northwind",
        &collected.receipt.inputs,
        &collected.receipt.sla,
        &collected.sla_settings,
        collected.started_at,
    );
    verify_portable_round_trip("northwind", &mon_check, ContractOutcome::Passed);
    verify_portable_round_trip("northwind", &sla_check, ContractOutcome::Passed);

    // Forge judged.inScope = 1 while settings.in_scope_repositories still declares 2 repositories.
    let forged_mon = readdressed_bundle("northwind", &mon_check, |doc| {
        doc["judged"]["inScope"] = json!(1);
        doc["judged"]["activeWithScan"] = json!(1);
    });
    assert!(
        forged_mon.replay_judged(RULES, &JUDGES).is_err(),
        "forged monitored bundle dropping an operator in_scope_repositories entry must be rejected"
    );

    let forged_sla = readdressed_bundle("northwind", &sla_check, |doc| {
        doc["judged"]["monitored"]["inScope"] = json!(1);
        doc["judged"]["monitored"]["activeWithScan"] = json!(1);
    });
    assert!(
        forged_sla.replay_judged(RULES, &JUDGES).is_err(),
        "forged SLA bundle dropping an operator in_scope_repositories entry must be rejected"
    );
}

#[test]
fn exact_deadline_and_scan_window_boundaries() {
    let now = Utc::now();
    let settings = configured_settings(Some(7), Some(14), Some(30), None);
    let make_inputs = |scan_age: ChronoDuration, critical_age: ChronoDuration| Inputs {
        refused_scms: Vec::new(),
        region: Region::Us01,
        configured_org_id: None,
        observed_at: now,
        parameters: settings.parameters(),
        expected_repositories: Vec::new(),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        orgs_error: None,
        orgs: vec![SnykOrg {
            id: ORG_NORTHWIND_ID.to_owned(),
            name: "Northwind".to_owned(),
            slug: Some("northwind".to_owned()),
            group_id: None,
            is_personal: false,
        }],
        targets: vec![SnykTarget {
            id: TARGET_PAYMENTS_ID.to_owned(),
            org_id: ORG_NORTHWIND_ID.to_owned(),
            display_name: "Northwind/Payments-API".to_owned(),
            url: Some("https://github.com/Northwind/Payments-API".to_owned()),
            is_private: true,
            integration_type: Some("github-cloud-app".to_owned()),
            created_at: Some(now - ChronoDuration::days(60)),
        }],
        projects: vec![SnykProject {
            id: PROJECT_PAYMENTS_NPM_ID.to_owned(),
            org_id: ORG_NORTHWIND_ID.to_owned(),
            target_id: Some(TARGET_PAYMENTS_ID.to_owned()),
            name: "Northwind/Payments-API:package.json".to_owned(),
            status: "active".to_owned(),
            project_type: Some("npm".to_owned()),
            origin: Some("github-cloud-app".to_owned()),
            target_file: Some("package.json".to_owned()),
            target_reference: Some("main".to_owned()),
            recurring_test_frequency: Some("daily".to_owned()),
            created_at: Some(now - ChronoDuration::days(60)),
            last_scanned_at: Some(now - scan_age),
            issue_counts_updated_at: Some(now - scan_age),
            dependency_total_updated_at: None,
            cli_monitored_at: None,
        }],
        issues: vec![SnykIssue {
            id: ISSUE_CRIT_OVERDUE_ID.to_owned(),
            org_id: ORG_NORTHWIND_ID.to_owned(),
            key: "SNYK-JS-BOUNDARY-1".to_owned(),
            title: "Boundary critical issue".to_owned(),
            description: None,
            issue_type: Some("package_vulnerability".to_owned()),
            effective_severity_level: "critical".to_owned(),
            status: "open".to_owned(),
            ignored: false,
            ignore_id: None,
            created_at: now - critical_age,
            updated_at: Some(now),
            project_status: Some("active".to_owned()),
            scan_item_id: PROJECT_PAYMENTS_NPM_ID.to_owned(),
            scan_item_type: "project".to_owned(),
            problems: Vec::new(),
            severities: Vec::new(),
            fix_available: true,
        }],
        org_errors: Vec::new(),
    };

    // Exact scan_window_days (7d) and exact critical_days (14d) MUST PASS.
    let exact = Receipt::new(make_inputs(
        ChronoDuration::days(7),
        ChronoDuration::days(14),
    ));
    assert_eq!(exact.monitored.outcome, Outcome::Passed);
    assert_eq!(exact.monitored.monitored_recent, 1);
    assert_eq!(exact.monitored.stale_scan, 0);
    assert_eq!(exact.sla.outcome, Outcome::Passed);
    assert_eq!(exact.sla.overdue_critical, 0);
    verify_portable_round_trip(
        "northwind",
        &monitored_result(
            "northwind",
            &exact.inputs,
            &exact.monitored,
            &settings.monitored,
            now,
        ),
        ContractOutcome::Passed,
    );
    verify_portable_round_trip(
        "northwind",
        &sla_result("northwind", &exact.inputs, &exact.sla, &settings.sla, now),
        ContractOutcome::Passed,
    );

    // 1 second past scan_window_days -> StaleScan (InsufficientEvidence on both rules).
    let stale_by_1s = Receipt::new(make_inputs(
        ChronoDuration::days(7) + ChronoDuration::seconds(1),
        ChronoDuration::days(14),
    ));
    assert_eq!(stale_by_1s.monitored.outcome, Outcome::InsufficientEvidence);
    assert_eq!(stale_by_1s.monitored.stale_scan, 1);
    assert_eq!(stale_by_1s.sla.outcome, Outcome::InsufficientEvidence);
    verify_portable_round_trip(
        "northwind",
        &monitored_result(
            "northwind",
            &stale_by_1s.inputs,
            &stale_by_1s.monitored,
            &settings.monitored,
            now,
        ),
        ContractOutcome::InsufficientEvidence,
    );
    verify_portable_round_trip(
        "northwind",
        &sla_result(
            "northwind",
            &stale_by_1s.inputs,
            &stale_by_1s.sla,
            &settings.sla,
            now,
        ),
        ContractOutcome::InsufficientEvidence,
    );

    // 1 second past critical_days -> Failed on SLA, Passed on Monitored.
    let overdue_by_1s = Receipt::new(make_inputs(
        ChronoDuration::days(7),
        ChronoDuration::days(14) + ChronoDuration::seconds(1),
    ));
    assert_eq!(overdue_by_1s.monitored.outcome, Outcome::Passed);
    assert_eq!(overdue_by_1s.sla.outcome, Outcome::Failed);
    assert_eq!(overdue_by_1s.sla.overdue_critical, 1);
    verify_portable_round_trip(
        "northwind",
        &sla_result(
            "northwind",
            &overdue_by_1s.inputs,
            &overdue_by_1s.sla,
            &settings.sla,
            now,
        ),
        ContractOutcome::Failed,
    );
}

fn minimal_org() -> SnykOrg {
    SnykOrg {
        id: ORG_NORTHWIND_ID.to_owned(),
        name: "Northwind".to_owned(),
        slug: Some("northwind".to_owned()),
        group_id: None,
        is_personal: false,
    }
}

fn minimal_project(
    id: &str,
    target_id: &str,
    name: &str,
    status: &str,
    last_scanned_at: Option<chrono::DateTime<Utc>>,
) -> SnykProject {
    SnykProject {
        id: id.to_owned(),
        org_id: ORG_NORTHWIND_ID.to_owned(),
        target_id: Some(target_id.to_owned()),
        name: name.to_owned(),
        status: status.to_owned(),
        project_type: Some("npm".to_owned()),
        origin: Some("github-cloud-app".to_owned()),
        target_file: Some("package.json".to_owned()),
        target_reference: Some("main".to_owned()),
        recurring_test_frequency: Some("daily".to_owned()),
        created_at: last_scanned_at,
        last_scanned_at,
        issue_counts_updated_at: last_scanned_at,
        dependency_total_updated_at: None,
        cli_monitored_at: None,
    }
}

fn minimal_issue(
    id: &str,
    severity: &str,
    issue_type: Option<&str>,
    ignored: bool,
    ignore_id: Option<&str>,
    created_at: chrono::DateTime<Utc>,
    scan_item_id: &str,
) -> SnykIssue {
    SnykIssue {
        id: id.to_owned(),
        org_id: ORG_NORTHWIND_ID.to_owned(),
        key: format!("SNYK-JS-{id}"),
        title: format!("Synthetic {severity} finding {id}"),
        description: Some("Detailed advisory body.".to_owned()),
        issue_type: issue_type.map(str::to_owned),
        effective_severity_level: severity.to_owned(),
        status: "open".to_owned(),
        ignored,
        ignore_id: ignore_id.map(str::to_owned),
        created_at,
        updated_at: Some(created_at),
        project_status: Some("active".to_owned()),
        scan_item_id: scan_item_id.to_owned(),
        scan_item_type: "project".to_owned(),
        problems: Vec::new(),
        severities: Vec::new(),
        fix_available: true,
    }
}

#[test]
fn snyk_ignore_is_informational_and_only_open_compliance_dispositions_exempt_sla() {
    let now = Utc::now();
    let settings = configured_settings(Some(7), Some(14), Some(30), None);
    let base_inputs = Inputs {
        refused_scms: Vec::new(),
        region: Region::Us01,
        configured_org_id: None,
        observed_at: now,
        parameters: settings.parameters(),
        expected_repositories: Vec::new(),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        orgs_error: None,
        orgs: vec![minimal_org()],
        targets: vec![SnykTarget {
            id: TARGET_PAYMENTS_ID.to_owned(),
            org_id: ORG_NORTHWIND_ID.to_owned(),
            display_name: "northwind/payments-api".to_owned(),
            url: Some("https://github.com/northwind/payments-api".to_owned()),
            is_private: true,
            integration_type: Some("github-cloud-app".to_owned()),
            created_at: Some(now - ChronoDuration::days(90)),
        }],
        projects: vec![minimal_project(
            PROJECT_PAYMENTS_NPM_ID,
            TARGET_PAYMENTS_ID,
            "northwind/payments-api:package.json",
            "active",
            Some(now - ChronoDuration::hours(2)),
        )],
        issues: vec![
            // Overdue critical ignored in Snyk (NOT disposed in Open Compliance).
            minimal_issue(
                ISSUE_CRIT_IGNORED_ID,
                "critical",
                Some("package_vulnerability"),
                true,
                Some(IGNORE_TRAIL_ID),
                now - ChronoDuration::days(45),
                PROJECT_PAYMENTS_NPM_ID,
            ),
            // Overdue high NOT ignored in Snyk.
            minimal_issue(
                ISSUE_HIGH_OVERDUE_ID,
                "high",
                Some("package_vulnerability"),
                false,
                None,
                now - ChronoDuration::days(40),
                PROJECT_PAYMENTS_NPM_ID,
            ),
            // Medium ignored in Snyk (lower severity informational record).
            minimal_issue(
                ISSUE_LOW_CLEAN_ID,
                "medium",
                Some("package_vulnerability"),
                true,
                Some("55555555-2222-4333-8444-555555555502"),
                now - ChronoDuration::days(20),
                PROJECT_PAYMENTS_NPM_ID,
            ),
        ],
        org_errors: Vec::new(),
    };

    // 1. Without Open Compliance dispositions: Snyk-ignored critical counts toward SLA & repo
    //    open counts, stays strictly in `open_findings` (not `ignored_issues`), and fails SLA.
    let without_dispositions = Receipt::new(base_inputs.clone());
    assert_eq!(without_dispositions.monitored.outcome, Outcome::Passed);
    assert_eq!(
        without_dispositions.monitored.repositories[0].open_critical,
        1
    );
    assert_eq!(without_dispositions.monitored.repositories[0].open_high, 1);
    assert_eq!(
        without_dispositions.monitored.repositories[0].open_medium,
        1
    );
    assert_eq!(
        without_dispositions.monitored.repositories[0].ignored_count,
        2
    );

    assert_eq!(without_dispositions.sla.outcome, Outcome::Failed);
    assert_eq!(without_dispositions.sla.open_critical, 1);
    assert_eq!(without_dispositions.sla.overdue_critical, 1);
    assert_eq!(without_dispositions.sla.open_high, 1);
    assert_eq!(without_dispositions.sla.overdue_high, 1);
    assert_eq!(without_dispositions.sla.ignored_count, 2);
    assert_eq!(without_dispositions.sla.ignored_critical, 1);
    assert_eq!(without_dispositions.sla.open_findings.len(), 2);
    assert_eq!(
        without_dispositions.sla.open_findings[0].id,
        ISSUE_CRIT_IGNORED_ID
    );
    assert!(without_dispositions.sla.open_findings[0].ignored_in_snyk);
    assert_eq!(
        without_dispositions.sla.open_findings[0]
            .ignore_id
            .as_deref(),
        Some(IGNORE_TRAIL_ID)
    );
    // Strictly disjoint: only the lower-severity medium ignore enters `ignored_issues`.
    assert_eq!(without_dispositions.sla.ignored_issues.len(), 1);
    assert_eq!(
        without_dispositions.sla.ignored_issues[0].id,
        ISSUE_LOW_CLEAN_ID
    );
    assert_eq!(without_dispositions.sla.ignored_issues[0].disposition, None);

    let failed_check = sla_result(
        "northwind",
        &without_dispositions.inputs,
        &without_dispositions.sla,
        &settings.sla,
        now,
    );
    let obs_text: String = failed_check
        .observations()
        .iter()
        .map(|obs| format!("{}: {}", obs.key, obs.detail))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(obs_text.contains("counts toward SLA until accepted or marked false positive"));
    assert!(obs_text.contains("Informational Snyk ignore record"));
    assert!(!obs_text.contains("without breaching SLA"));
    assert!(!obs_text.contains("unignored"));
    verify_portable_round_trip("northwind", &failed_check, ContractOutcome::Failed);

    // 2. With Open Compliance dual-control dispositions (Accepted on critical, FalsePositive on
    //    high): both leave SLA and repo open counts, Snyk-ignored accepted moves into
    //    `ignored_issues` with `disposition = Some(Accepted)`, non-ignored FP does not inflate
    //    `ignored_issues`, and SLA passes and replays offline.
    let mut disposed_inputs = base_inputs;
    disposed_inputs.register_dispositions = vec![
        DisposedVulnerability {
            external_key: format!("snyk:{ORG_NORTHWIND_ID}:{ISSUE_CRIT_IGNORED_ID}")
                .to_ascii_uppercase(),
            disposition: VulnerabilityDisposition::Accepted,
        },
        DisposedVulnerability {
            external_key: format!("snyk:{ORG_NORTHWIND_ID}:{ISSUE_HIGH_OVERDUE_ID}"),
            disposition: VulnerabilityDisposition::FalsePositive,
        },
    ];
    let with_dispositions = Receipt::new(disposed_inputs);
    assert_eq!(with_dispositions.monitored.repositories[0].open_critical, 0);
    assert_eq!(with_dispositions.monitored.repositories[0].open_high, 0);
    assert_eq!(with_dispositions.monitored.repositories[0].open_medium, 1);
    assert_eq!(with_dispositions.monitored.repositories[0].ignored_count, 2);

    assert_eq!(with_dispositions.sla.outcome, Outcome::Passed);
    assert_eq!(with_dispositions.sla.open_critical, 0);
    assert_eq!(with_dispositions.sla.open_high, 0);
    assert_eq!(with_dispositions.sla.overdue_critical, 0);
    assert_eq!(with_dispositions.sla.overdue_high, 0);
    assert!(with_dispositions.sla.open_findings.is_empty());
    assert_eq!(with_dispositions.sla.ignored_count, 2);
    assert_eq!(with_dispositions.sla.ignored_critical, 1);
    assert_eq!(with_dispositions.sla.ignored_issues.len(), 2);
    assert_eq!(
        with_dispositions.sla.ignored_issues[0].id,
        ISSUE_CRIT_IGNORED_ID
    );
    assert_eq!(
        with_dispositions.sla.ignored_issues[0].disposition,
        Some(VulnerabilityDisposition::Accepted)
    );
    assert_eq!(
        with_dispositions.sla.ignored_issues[1].id,
        ISSUE_LOW_CLEAN_ID
    );
    assert_eq!(with_dispositions.sla.ignored_issues[1].disposition, None);
    assert_eq!(
        with_dispositions.replay(),
        Some((Outcome::Passed, Outcome::Passed))
    );

    let passed_check = sla_result(
        "northwind",
        &with_dispositions.inputs,
        &with_dispositions.sla,
        &settings.sla,
        now,
    );
    let passed_obs_text: String = passed_check
        .observations()
        .iter()
        .map(|obs| obs.detail.as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        passed_obs_text.contains("Excluded from SLA by Open Compliance disposition (accepted).")
    );
    verify_portable_round_trip("northwind", &passed_check, ContractOutcome::Passed);
}

#[test]
fn license_issues_excluded_from_sla_and_register_feed() {
    let now = Utc::now();
    let settings = configured_settings(Some(7), Some(14), Some(30), None);
    let inputs = Inputs {
        refused_scms: Vec::new(),
        region: Region::Us01,
        configured_org_id: None,
        observed_at: now,
        parameters: settings.parameters(),
        expected_repositories: Vec::new(),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        orgs_error: None,
        orgs: vec![minimal_org()],
        targets: vec![SnykTarget {
            id: TARGET_PAYMENTS_ID.to_owned(),
            org_id: ORG_NORTHWIND_ID.to_owned(),
            display_name: "northwind/payments-api".to_owned(),
            url: Some("https://github.com/northwind/payments-api".to_owned()),
            is_private: true,
            integration_type: Some("github-cloud-app".to_owned()),
            created_at: Some(now - ChronoDuration::days(60)),
        }],
        projects: vec![minimal_project(
            PROJECT_PAYMENTS_NPM_ID,
            TARGET_PAYMENTS_ID,
            "northwind/payments-api:package.json",
            "active",
            Some(now - ChronoDuration::hours(2)),
        )],
        issues: vec![
            // Overdue critical license issue on active project — defensively excluded.
            minimal_issue(
                ISSUE_CRIT_OVERDUE_ID,
                "critical",
                Some("license"),
                false,
                None,
                now - ChronoDuration::days(90),
                PROJECT_PAYMENTS_NPM_ID,
            ),
            // License issue with an unknown project ID — must not create an orphan PaginationGap.
            minimal_issue(
                ISSUE_HIGH_OVERDUE_ID,
                "high",
                Some("LICENSE"),
                false,
                None,
                now - ChronoDuration::days(90),
                "99999999-2222-4333-8444-555555555599",
            ),
            // Regular low security finding — kept in repo counts and register feed.
            minimal_issue(
                ISSUE_LOW_CLEAN_ID,
                "low",
                Some("package_vulnerability"),
                false,
                None,
                now - ChronoDuration::days(3),
                PROJECT_PAYMENTS_NPM_ID,
            ),
        ],
        org_errors: Vec::new(),
    };

    let receipt = Receipt::new(inputs);
    assert_eq!(receipt.monitored.outcome, Outcome::Passed);
    assert_eq!(receipt.monitored.repositories[0].open_critical, 0);
    assert_eq!(receipt.monitored.repositories[0].open_high, 0);
    assert_eq!(receipt.monitored.repositories[0].open_low, 1);

    assert_eq!(receipt.sla.outcome, Outcome::Passed);
    assert_eq!(receipt.sla.open_critical, 0);
    assert_eq!(receipt.sla.overdue_critical, 0);
    assert_eq!(receipt.sla.orphan_issue_count, 0);
    assert!(receipt.sla.open_findings.is_empty());
    assert!(scan_complete_for_feed(&receipt.inputs, None));

    let feed = vulnerability_feed_findings(&receipt.inputs);
    assert_eq!(feed.len(), 1);
    assert_eq!(
        feed[0].external_key,
        format!("snyk:{ORG_NORTHWIND_ID}:{ISSUE_LOW_CLEAN_ID}")
    );
}

#[test]
fn multi_project_repo_requires_all_active_projects_fresh_and_names_stale_project() {
    let now = Utc::now();
    let settings = configured_settings(Some(7), Some(14), Some(30), None);
    let fresh_scan = now - ChronoDuration::hours(2);
    let stale_scan = now - ChronoDuration::days(20);

    let make_inputs =
        |second_project_name: &str,
         second_project_status: &str,
         second_project_scan: Option<chrono::DateTime<Utc>>| Inputs {
            refused_scms: Vec::new(),
            region: Region::Us01,
            configured_org_id: None,
            observed_at: now,
            parameters: settings.parameters(),
            expected_repositories: Vec::new(),
            register_dispositions: Vec::new(),
            missing_permissions: Vec::new(),
            orgs_error: None,
            orgs: vec![minimal_org()],
            targets: vec![SnykTarget {
                id: TARGET_PAYMENTS_ID.to_owned(),
                org_id: ORG_NORTHWIND_ID.to_owned(),
                display_name: "northwind/payments-api".to_owned(),
                url: Some("https://github.com/northwind/payments-api".to_owned()),
                is_private: true,
                integration_type: Some("github-cloud-app".to_owned()),
                created_at: Some(now - ChronoDuration::days(60)),
            }],
            projects: vec![
                minimal_project(
                    PROJECT_PAYMENTS_NPM_ID,
                    TARGET_PAYMENTS_ID,
                    "northwind/payments-api:package.json",
                    "active",
                    Some(fresh_scan),
                ),
                minimal_project(
                    PROJECT_PAYMENTS_CODE_ID,
                    TARGET_PAYMENTS_ID,
                    second_project_name,
                    second_project_status,
                    second_project_scan,
                ),
            ],
            issues: Vec::new(),
            org_errors: Vec::new(),
        };

    // 1. One fresh active project + one stale active project -> StaleScan naming the stale project,
    //    `last_scanned_at` = oldest active scan, both rules InsufficientEvidence, replays cleanly.
    let stale_receipt = Receipt::new(make_inputs(
        "northwind/payments-api:Dockerfile",
        "active",
        Some(stale_scan),
    ));
    assert_eq!(
        stale_receipt.monitored.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(stale_receipt.monitored.stale_scan, 1);
    assert_eq!(stale_receipt.sla.outcome, Outcome::InsufficientEvidence);
    let stale_repo = &stale_receipt.monitored.repositories[0];
    assert_eq!(stale_repo.standing, RepositoryStanding::StaleScan);
    assert_eq!(stale_repo.last_scanned_at, Some(stale_scan));
    assert_eq!(
        stale_repo.stale_projects,
        vec!["northwind/payments-api:Dockerfile"]
    );
    assert!(
        stale_repo
            .reason
            .contains("northwind/payments-api:Dockerfile")
    );
    let mon_check = monitored_result(
        "northwind",
        &stale_receipt.inputs,
        &stale_receipt.monitored,
        &settings.monitored,
        now,
    );
    assert!(mon_check.observations().iter().any(|obs| {
        obs.key == "repo-0" && obs.detail.contains("northwind/payments-api:Dockerfile")
    }));
    verify_portable_round_trip(
        "northwind",
        &mon_check,
        ContractOutcome::InsufficientEvidence,
    );
    verify_portable_round_trip(
        "northwind",
        &sla_result(
            "northwind",
            &stale_receipt.inputs,
            &stale_receipt.sla,
            &settings.sla,
            now,
        ),
        ContractOutcome::InsufficientEvidence,
    );

    // 2. One fresh active project + one active project with missing (`None`) scan timestamp ->
    //    `last_scanned_at` MUST be `None` (never displaying the sibling fresh scan beside StaleScan),
    //    names the missing-scan project, and blocks both rules.
    let missing_receipt = Receipt::new(make_inputs(
        "northwind/payments-api:Cargo.toml",
        "active",
        None,
    ));
    assert_eq!(
        missing_receipt.monitored.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(missing_receipt.sla.outcome, Outcome::InsufficientEvidence);
    let missing_repo = &missing_receipt.monitored.repositories[0];
    assert_eq!(missing_repo.standing, RepositoryStanding::StaleScan);
    assert_eq!(missing_repo.last_scanned_at, None);
    assert_eq!(
        missing_repo.stale_projects,
        vec!["northwind/payments-api:Cargo.toml"]
    );
    assert!(
        missing_repo
            .reason
            .contains("northwind/payments-api:Cargo.toml")
    );
    verify_portable_round_trip(
        "northwind",
        &monitored_result(
            "northwind",
            &missing_receipt.inputs,
            &missing_receipt.monitored,
            &settings.monitored,
            now,
        ),
        ContractOutcome::InsufficientEvidence,
    );

    // 3. One fresh active project + one stale INACTIVE project -> Passes (inactive ignored).
    let inactive_sibling = Receipt::new(make_inputs(
        "northwind/payments-api:legacy.dockerfile",
        "inactive",
        Some(stale_scan),
    ));
    assert_eq!(inactive_sibling.monitored.outcome, Outcome::Passed);
    assert_eq!(inactive_sibling.sla.outcome, Outcome::Passed);
    assert!(
        inactive_sibling.monitored.repositories[0]
            .stale_projects
            .is_empty()
    );
    assert_eq!(
        inactive_sibling.monitored.repositories[0].last_scanned_at,
        Some(fresh_scan)
    );
}

#[test]
fn target_matching_isolates_scm_providers_excludes_container_targets_and_handles_gitlab_subpath() {
    let now = Utc::now();
    let fresh = now - ChronoDuration::hours(2);
    let settings = configured_settings(Some(7), Some(14), Some(30), None);

    let github_target_id = TARGET_PAYMENTS_ID;
    let gitlab_target_id = TARGET_WEB_ID;
    let container_target_id = "22222222-2222-4333-8444-555555555591";
    let self_managed_gitlab_target_id = "22222222-2222-4333-8444-555555555592";
    let wrong_gitlab_host_target_id = "22222222-2222-4333-8444-555555555593";

    let gh_proj_id = PROJECT_PAYMENTS_NPM_ID;
    let gl_proj_id = PROJECT_PAYMENTS_CODE_ID;
    let cr_proj_id = "33333333-2222-4333-8444-555555555591";
    let sm_gl_proj_id = "33333333-2222-4333-8444-555555555592";

    // 1. Container registry target (`github-cr`) and GitLab target MUST NOT satisfy GitHub repo.
    let cr_only_inputs = Inputs {
        refused_scms: Vec::new(),
        region: Region::Us01,
        configured_org_id: None,
        observed_at: now,
        parameters: settings.parameters(),
        expected_repositories: vec![ExpectedRepository {
            provider: "github".to_owned(),
            canonical_slug: "acme/api".to_owned(),
            display_name: "acme/api".to_owned(),
            web_url: Some("https://github.com/acme/api".to_owned()),
            host: Some("github.com".to_owned()),
            base_path: None,
        }],
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        orgs_error: None,
        orgs: vec![minimal_org()],
        targets: vec![
            SnykTarget {
                id: container_target_id.to_owned(),
                org_id: ORG_NORTHWIND_ID.to_owned(),
                display_name: "acme/api".to_owned(),
                url: None,
                is_private: true,
                integration_type: Some("github-cr".to_owned()),
                created_at: Some(fresh),
            },
            SnykTarget {
                id: gitlab_target_id.to_owned(),
                org_id: ORG_NORTHWIND_ID.to_owned(),
                display_name: "acme/api".to_owned(),
                url: Some("https://gitlab.com/acme/api".to_owned()),
                is_private: true,
                integration_type: Some("gitlab".to_owned()),
                created_at: Some(fresh),
            },
        ],
        projects: vec![
            minimal_project(
                cr_proj_id,
                container_target_id,
                "acme/api:img",
                "active",
                Some(fresh),
            ),
            minimal_project(
                gl_proj_id,
                gitlab_target_id,
                "acme/api:pkg",
                "active",
                Some(fresh),
            ),
        ],
        issues: vec![minimal_issue(
            ISSUE_CRIT_OVERDUE_ID,
            "critical",
            Some("package_vulnerability"),
            false,
            None,
            now - ChronoDuration::days(45),
            gl_proj_id,
        )],
        org_errors: Vec::new(),
    };
    let cr_only = Receipt::new(cr_only_inputs);
    assert_eq!(cr_only.monitored.outcome, Outcome::Failed);
    assert_eq!(cr_only.monitored.never_scanned, 1);
    assert!(cr_only.monitored.repositories[0].target_ids.is_empty());
    assert_eq!(cr_only.monitored.repositories[0].open_critical, 0);
    // Out-of-scope GitLab overdue critical must NOT bleed into GitHub-only SLA check.
    assert_eq!(cr_only.sla.open_critical, 0);
    assert_eq!(cr_only.sla.outcome, Outcome::InsufficientEvidence);

    // 2. Both GitHub `acme/api` (live `url: None` target!) and GitLab `acme/api` in scope, PLUS
    //    self-managed GitLab with `/gitlab` base path (matching `git.corp.example/gitlab/acme/svc`
    //    and rejecting `gitlab.com/acme/svc`): disambiguated `canonical_key`s AND accurate
    //    `target.id`-keyed open issue counts per repository!
    let multi_scm_inputs = Inputs {
        refused_scms: Vec::new(),
        region: Region::Us01,
        configured_org_id: None,
        observed_at: now,
        parameters: settings.parameters(),
        expected_repositories: vec![
            ExpectedRepository {
                provider: "github".to_owned(),
                canonical_slug: "acme/api".to_owned(),
                display_name: "acme/api".to_owned(),
                web_url: Some("https://github.com/acme/api".to_owned()),
                host: Some("github.com".to_owned()),
                base_path: None,
            },
            ExpectedRepository {
                provider: "gitlab".to_owned(),
                canonical_slug: "acme/api".to_owned(),
                display_name: "acme/api".to_owned(),
                web_url: Some("https://gitlab.com/acme/api".to_owned()),
                host: Some("gitlab.com".to_owned()),
                base_path: None,
            },
            ExpectedRepository {
                provider: "gitlab".to_owned(),
                canonical_slug: "acme/service".to_owned(),
                display_name: "acme/service".to_owned(),
                web_url: Some("https://git.corp.example/gitlab/acme/service".to_owned()),
                host: Some("git.corp.example".to_owned()),
                base_path: Some("gitlab".to_owned()),
            },
        ],
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        orgs_error: None,
        orgs: vec![minimal_org()],
        targets: vec![
            // Live Snyk GitHub target with `url: None` must still match on ScmFamily + display_name.
            SnykTarget {
                id: github_target_id.to_owned(),
                org_id: ORG_NORTHWIND_ID.to_owned(),
                display_name: "acme/api".to_owned(),
                url: None,
                is_private: true,
                integration_type: Some("github-cloud-app".to_owned()),
                created_at: Some(fresh),
            },
            SnykTarget {
                id: gitlab_target_id.to_owned(),
                org_id: ORG_NORTHWIND_ID.to_owned(),
                display_name: "acme/api".to_owned(),
                url: Some("https://gitlab.com/acme/api".to_owned()),
                is_private: true,
                integration_type: Some("gitlab".to_owned()),
                created_at: Some(fresh),
            },
            SnykTarget {
                id: self_managed_gitlab_target_id.to_owned(),
                org_id: ORG_NORTHWIND_ID.to_owned(),
                display_name: "acme/service".to_owned(),
                url: Some("https://git.corp.example/gitlab/acme/service".to_owned()),
                is_private: true,
                integration_type: Some("gitlab".to_owned()),
                created_at: Some(fresh),
            },
            // Wrong host (`gitlab.com`) must NOT match self-managed `git.corp.example` entry.
            SnykTarget {
                id: wrong_gitlab_host_target_id.to_owned(),
                org_id: ORG_NORTHWIND_ID.to_owned(),
                display_name: "acme/service".to_owned(),
                url: Some("https://gitlab.com/acme/service".to_owned()),
                is_private: true,
                integration_type: Some("gitlab".to_owned()),
                created_at: Some(fresh),
            },
        ],
        projects: vec![
            minimal_project(
                gh_proj_id,
                github_target_id,
                "gh-api:pkg",
                "active",
                Some(fresh),
            ),
            minimal_project(
                gl_proj_id,
                gitlab_target_id,
                "gl-api:pkg",
                "active",
                Some(fresh),
            ),
            minimal_project(
                sm_gl_proj_id,
                self_managed_gitlab_target_id,
                "sm-svc:pkg",
                "active",
                Some(fresh),
            ),
        ],
        issues: vec![
            minimal_issue(
                ISSUE_CRIT_RECENT_ID,
                "critical",
                Some("package_vulnerability"),
                false,
                None,
                now - ChronoDuration::days(2),
                gh_proj_id,
            ),
            minimal_issue(
                ISSUE_HIGH_OVERDUE_ID,
                "high",
                Some("package_vulnerability"),
                false,
                None,
                now - ChronoDuration::days(5),
                gl_proj_id,
            ),
        ],
        org_errors: Vec::new(),
    };
    let multi = Receipt::new(multi_scm_inputs);
    assert_eq!(multi.monitored.outcome, Outcome::Passed);
    assert_eq!(multi.monitored.in_scope_repositories, 3);
    let gh_repo = multi
        .monitored
        .repositories
        .iter()
        .find(|repo| repo.canonical_key == "github:acme/api")
        .expect("disambiguated github:acme/api");
    assert_eq!(gh_repo.target_ids, vec![github_target_id]);
    assert_eq!(gh_repo.open_critical, 1);
    assert_eq!(gh_repo.open_high, 0);

    let gl_repo = multi
        .monitored
        .repositories
        .iter()
        .find(|repo| repo.canonical_key == "gitlab:acme/api")
        .expect("disambiguated gitlab:acme/api");
    assert_eq!(gl_repo.target_ids, vec![gitlab_target_id]);
    assert_eq!(gl_repo.open_critical, 0);
    assert_eq!(gl_repo.open_high, 1);

    let sm_repo = multi
        .monitored
        .repositories
        .iter()
        .find(|repo| repo.canonical_key == "acme/service")
        .expect("unique self-managed GitLab repo keeps plain slug");
    assert_eq!(sm_repo.target_ids, vec![self_managed_gitlab_target_id]);
    assert_eq!(multi.sla.outcome, Outcome::Passed);
    assert_eq!(multi.sla.open_critical, 1);
    assert_eq!(multi.sla.open_high, 1);

    // 3. `ScopeSource::Parameter` URL overrides on two distinct hosts do NOT collapse and reject
    //    `github-cr` container targets while replaying portable bundles cleanly.
    let override_settings = configured_settings(
        Some(7),
        Some(14),
        Some(30),
        Some(vec![
            "https://github.com/acme/api",
            "https://gitlab.com/acme/api",
        ]),
    );
    let override_inputs = Inputs {
        refused_scms: Vec::new(),
        region: Region::Us01,
        configured_org_id: None,
        observed_at: now,
        parameters: override_settings.parameters(),
        expected_repositories: Vec::new(),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        orgs_error: None,
        orgs: vec![minimal_org()],
        targets: vec![
            SnykTarget {
                id: github_target_id.to_owned(),
                org_id: ORG_NORTHWIND_ID.to_owned(),
                display_name: "acme/api".to_owned(),
                url: None,
                is_private: true,
                integration_type: Some("github-cloud-app".to_owned()),
                created_at: Some(fresh),
            },
            SnykTarget {
                id: container_target_id.to_owned(),
                org_id: ORG_NORTHWIND_ID.to_owned(),
                display_name: "acme/api".to_owned(),
                url: None,
                is_private: true,
                integration_type: Some("gitlab-cr".to_owned()),
                created_at: Some(fresh),
            },
        ],
        projects: vec![
            minimal_project(
                gh_proj_id,
                github_target_id,
                "gh-api:pkg",
                "active",
                Some(fresh),
            ),
            minimal_project(
                cr_proj_id,
                container_target_id,
                "gl-cr:img",
                "active",
                Some(fresh),
            ),
        ],
        issues: Vec::new(),
        org_errors: Vec::new(),
    };
    let override_receipt = Receipt::new(override_inputs);
    assert_eq!(
        override_receipt.monitored.scope_source,
        ScopeSource::Parameter
    );
    assert_eq!(override_receipt.monitored.in_scope_repositories, 2);
    assert_eq!(override_receipt.monitored.monitored_recent, 1);
    assert_eq!(override_receipt.monitored.never_scanned, 1);
    assert_eq!(override_receipt.monitored.outcome, Outcome::Failed);
    verify_portable_round_trip(
        "northwind",
        &monitored_result(
            "northwind",
            &override_receipt.inputs,
            &override_receipt.monitored,
            &override_settings.monitored,
            now,
        ),
        ContractOutcome::Failed,
    );
}

#[test]
fn receipt_json_omits_issue_description_and_replays_offline() {
    let now = Utc::now();
    let settings = configured_settings(Some(7), Some(14), Some(30), None);
    let sentinel_markdown = "SENSITIVE_MARKDOWN_BODY_MUST_NOT_BLOAT_RECEIPT_JSONB";
    let mut issue = minimal_issue(
        ISSUE_CRIT_RECENT_ID,
        "critical",
        Some("package_vulnerability"),
        false,
        None,
        now - ChronoDuration::days(2),
        PROJECT_PAYMENTS_NPM_ID,
    );
    issue.description = Some(sentinel_markdown.to_owned());

    let inputs = Inputs {
        refused_scms: Vec::new(),
        region: Region::Us01,
        configured_org_id: None,
        observed_at: now,
        parameters: settings.parameters(),
        expected_repositories: Vec::new(),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        orgs_error: None,
        orgs: vec![minimal_org()],
        targets: vec![SnykTarget {
            id: TARGET_PAYMENTS_ID.to_owned(),
            org_id: ORG_NORTHWIND_ID.to_owned(),
            display_name: "northwind/payments-api".to_owned(),
            url: Some("https://github.com/northwind/payments-api".to_owned()),
            is_private: true,
            integration_type: Some("github-cloud-app".to_owned()),
            created_at: Some(now - ChronoDuration::days(30)),
        }],
        projects: vec![minimal_project(
            PROJECT_PAYMENTS_NPM_ID,
            TARGET_PAYMENTS_ID,
            "northwind/payments-api:package.json",
            "active",
            Some(now - ChronoDuration::hours(2)),
        )],
        issues: vec![issue],
        org_errors: Vec::new(),
    };

    let receipt = Receipt::new(inputs);
    // In-memory vulnerability feed still sees the truncated advisory description.
    let feed = vulnerability_feed_findings(&receipt.inputs);
    assert_eq!(feed.len(), 1);
    assert!(feed[0].description.contains(sentinel_markdown));

    // Serialized receipt JSON omits `description` entirely while deserializing & replaying cleanly.
    let serialized = serde_json::to_string(&receipt).unwrap();
    assert!(!serialized.contains(sentinel_markdown));
    let json_val: JsonValue = serde_json::from_str(&serialized).unwrap();
    assert!(
        json_val["inputs"]["issues"][0].get("description").is_none(),
        "serialized receipt must omit SnykIssue.description"
    );

    let round_tripped: Receipt = serde_json::from_str(&serialized).unwrap();
    assert_eq!(round_tripped.inputs.issues[0].description, None);
    assert_eq!(round_tripped.replay(), receipt.replay());
    assert_eq!(
        round_tripped.replay(),
        Some((Outcome::Passed, Outcome::Passed))
    );
}

#[test]
fn config_refuses_approval_example() {
    let mut approval_policy =
        AccessPolicy::new("https://compliance.example", false, false).unwrap();
    approval_policy.approval_example = true;
    let map: HashMap<&str, &str> = [
        (WORKSPACE, "northwind"),
        (REGION, "SNYK-US-01"),
        (API_TOKEN_FILE, "/run/secrets/snyk_api_token"),
    ]
    .into_iter()
    .collect();
    let err = Config::from_settings(&approval_policy, true, |key| {
        map.get(key).map(|value| (*value).to_owned())
    })
    .unwrap_err();
    assert!(
        err.to_string().contains("approval example"),
        "expected approval example refusal, got: {err}"
    );
}

#[test]
fn rule_scope_decided_replays_and_invalidates_on_tightened_settings_and_changed_scope() {
    let now = Utc::now();
    let initial_settings = configured_settings(Some(7), Some(14), Some(30), None);

    // Clean run with 5-day-old scan -> decided for both rules under 7-day window.
    let clean_receipt = Receipt::new(Inputs {
        refused_scms: Vec::new(),
        region: Region::Us01,
        configured_org_id: None,
        observed_at: now,
        parameters: initial_settings.parameters(),
        expected_repositories: Vec::new(),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        orgs_error: None,
        orgs: vec![minimal_org()],
        targets: vec![SnykTarget {
            id: TARGET_PAYMENTS_ID.to_owned(),
            org_id: ORG_NORTHWIND_ID.to_owned(),
            display_name: "northwind/payments-api".to_owned(),
            url: Some("https://github.com/northwind/payments-api".to_owned()),
            is_private: true,
            integration_type: Some("github-cloud-app".to_owned()),
            created_at: Some(now - ChronoDuration::days(30)),
        }],
        projects: vec![minimal_project(
            PROJECT_PAYMENTS_NPM_ID,
            TARGET_PAYMENTS_ID,
            "northwind/payments-api:package.json",
            "active",
            Some(now - ChronoDuration::days(5)),
        )],
        issues: Vec::new(),
        org_errors: Vec::new(),
    });
    assert!(receipt_rule_decided(
        &clean_receipt,
        "passed",
        "passed",
        &initial_settings,
        MONITORED_RULE.id,
    ));
    assert!(receipt_rule_decided(
        &clean_receipt,
        "passed",
        "passed",
        &initial_settings,
        SLA_RULE.id,
    ));

    // Tightening `scan_window_days` to 3 days invalidates BOTH rules (`5d > 3d`).
    let tightened = configured_settings(Some(3), Some(14), Some(30), None);
    assert_eq!(
        clean_receipt.replay_with_settings(&tightened),
        Some((Outcome::InsufficientEvidence, Outcome::InsufficientEvidence))
    );
    assert!(!receipt_rule_decided(
        &clean_receipt,
        "passed",
        "passed",
        &tightened,
        MONITORED_RULE.id,
    ));
    assert!(!receipt_rule_decided(
        &clean_receipt,
        "passed",
        "passed",
        &tightened,
        SLA_RULE.id,
    ));

    // Modifying `in_scope_repositories` invalidates BOTH rules until re-run.
    let changed_scope = configured_settings(
        Some(7),
        Some(14),
        Some(30),
        Some(vec!["northwind/payments-api"]),
    );
    assert!(!receipt_rule_decided(
        &clean_receipt,
        "passed",
        "passed",
        &changed_scope,
        MONITORED_RULE.id,
    ));
    assert!(!receipt_rule_decided(
        &clean_receipt,
        "passed",
        "passed",
        &changed_scope,
        SLA_RULE.id,
    ));

    // Failed monitored run (1 NeverScanned + 1 fresh 5-day-old repo): tightening `scan_window_days`
    // to 3 days introduces a new stale repo (`stale_scan: 0 -> 1`) and invalidates `covers` even
    // though monitored still replays as Failed!
    let mut failed_inputs = clean_receipt.inputs.clone();
    failed_inputs.targets.push(SnykTarget {
        id: TARGET_WEB_ID.to_owned(),
        org_id: ORG_NORTHWIND_ID.to_owned(),
        display_name: "northwind/web-app".to_owned(),
        url: Some("https://github.com/northwind/web-app".to_owned()),
        is_private: true,
        integration_type: Some("github-cloud-app".to_owned()),
        created_at: Some(now - ChronoDuration::days(30)),
    });
    let failed_monitored = Receipt::new(failed_inputs);
    assert_eq!(failed_monitored.monitored.outcome, Outcome::Failed);
    assert_eq!(failed_monitored.monitored.stale_scan, 0);
    assert_eq!(failed_monitored.sla.outcome, Outcome::InsufficientEvidence);
    assert!(receipt_rule_decided(
        &failed_monitored,
        "failed",
        "insufficient_evidence",
        &initial_settings,
        MONITORED_RULE.id,
    ));
    assert!(
        !receipt_rule_decided(
            &failed_monitored,
            "failed",
            "insufficient_evidence",
            &initial_settings,
            SLA_RULE.id,
        ),
        "never-scanned SLA outcome is insufficient_evidence and must never count as decided"
    );
    assert!(
        !receipt_rule_decided(
            &failed_monitored,
            "failed",
            "insufficient_evidence",
            &tightened,
            MONITORED_RULE.id,
        ),
        "tightening scan_window_days after a Failed run introducing newly stale repos must invalidate coverage"
    );
}

#[test]
fn self_managed_gitlab_url_override_isolates_provider_and_preserves_subpath() {
    let now = Utc::now();
    let fresh = now - ChronoDuration::hours(2);
    let self_managed_expected = vec![ExpectedRepository {
        provider: "gitlab".to_owned(),
        canonical_slug: "platform/web-portal".to_owned(),
        display_name: "platform/web-portal".to_owned(),
        web_url: Some("https://git.corp.example/gitlab/platform/web-portal".to_owned()),
        host: Some("git.corp.example".to_owned()),
        base_path: Some("gitlab".to_owned()),
    }];

    // 1. Self-managed GitLab URL override with `/gitlab` base path must inherit GitLab ScmFamily
    //    from `unique_expected`, rejecting a live `url: None` GitHub target with the same slug.
    let with_subpath = configured_settings(
        Some(7),
        Some(14),
        Some(30),
        Some(vec!["https://git.corp.example/gitlab/platform/web-portal"]),
    );
    let github_spoof = Receipt::new(Inputs {
        refused_scms: Vec::new(),
        region: Region::Us01,
        configured_org_id: None,
        observed_at: now,
        parameters: with_subpath.parameters(),
        expected_repositories: self_managed_expected.clone(),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        orgs_error: None,
        orgs: vec![minimal_org()],
        targets: vec![SnykTarget {
            id: TARGET_PAYMENTS_ID.to_owned(),
            org_id: ORG_NORTHWIND_ID.to_owned(),
            display_name: "platform/web-portal".to_owned(),
            url: None,
            is_private: true,
            integration_type: Some("github-cloud-app".to_owned()),
            created_at: Some(fresh),
        }],
        projects: vec![minimal_project(
            PROJECT_PAYMENTS_NPM_ID,
            TARGET_PAYMENTS_ID,
            "platform/web-portal:package.json",
            "active",
            Some(fresh),
        )],
        issues: Vec::new(),
        org_errors: Vec::new(),
    });
    assert_eq!(github_spoof.monitored.scope_source, ScopeSource::Parameter);
    assert_eq!(github_spoof.monitored.outcome, Outcome::Failed);
    assert_eq!(github_spoof.monitored.never_scanned, 1);
    assert_eq!(
        github_spoof.monitored.repositories[0].standing,
        RepositoryStanding::NeverScanned
    );
    assert!(github_spoof.monitored.repositories[0].target_ids.is_empty());

    // 2. Self-managed GitLab URL override omitting `/gitlab` preserves `base_path = Some("gitlab")`
    //    so a Snyk GitLab target at `https://git.corp.example/gitlab/platform/web-portal` matches,
    //    while still ignoring the live `url: None` GitHub target.
    let without_subpath = configured_settings(
        Some(7),
        Some(14),
        Some(30),
        Some(vec!["https://git.corp.example/platform/web-portal"]),
    );
    let gitlab_matched = Receipt::new(Inputs {
        refused_scms: Vec::new(),
        region: Region::Us01,
        configured_org_id: None,
        observed_at: now,
        parameters: without_subpath.parameters(),
        expected_repositories: self_managed_expected,
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        orgs_error: None,
        orgs: vec![minimal_org()],
        targets: vec![
            SnykTarget {
                id: TARGET_PAYMENTS_ID.to_owned(),
                org_id: ORG_NORTHWIND_ID.to_owned(),
                display_name: "platform/web-portal".to_owned(),
                url: None,
                is_private: true,
                integration_type: Some("github-cloud-app".to_owned()),
                created_at: Some(fresh),
            },
            SnykTarget {
                id: TARGET_WEB_ID.to_owned(),
                org_id: ORG_NORTHWIND_ID.to_owned(),
                display_name: "platform/web-portal".to_owned(),
                url: Some("https://git.corp.example/gitlab/platform/web-portal".to_owned()),
                is_private: true,
                integration_type: Some("gitlab".to_owned()),
                created_at: Some(fresh),
            },
        ],
        projects: vec![
            minimal_project(
                PROJECT_PAYMENTS_NPM_ID,
                TARGET_PAYMENTS_ID,
                "gh-web-portal:package.json",
                "active",
                Some(fresh),
            ),
            minimal_project(
                PROJECT_PAYMENTS_CODE_ID,
                TARGET_WEB_ID,
                "gl-web-portal:package.json",
                "active",
                Some(fresh),
            ),
        ],
        issues: Vec::new(),
        org_errors: Vec::new(),
    });
    assert_eq!(
        gitlab_matched.monitored.scope_source,
        ScopeSource::Parameter
    );
    assert_eq!(gitlab_matched.monitored.outcome, Outcome::Passed);
    assert_eq!(gitlab_matched.monitored.monitored_recent, 1);
    assert_eq!(
        gitlab_matched.monitored.repositories[0].standing,
        RepositoryStanding::MonitoredRecent
    );
    assert_eq!(
        gitlab_matched.monitored.repositories[0].target_ids,
        vec![TARGET_WEB_ID]
    );
}

#[test]
fn the_receipt_records_every_refused_source_control_connector_of_the_workspace() {
    use crate::{
        connector_contract::Provider,
        repository_scope::{ActiveScmConfig, ScmDeploymentScope},
    };
    let scope = ScmDeploymentScope {
        refused: vec![
            (Provider::Github, Some("northwind".to_owned())),
            (Provider::AzureDevops, None),
            (Provider::Bitbucket, Some("acme".to_owned())),
            (Provider::Gitlab, Some("northwind".to_owned())),
        ],
        ..Default::default()
    };
    assert_eq!(
        super::schedule::refused_scms(&scope.for_workspace("northwind")),
        vec!["github", "azure_devops", "gitlab"]
    );
    assert_eq!(
        super::schedule::refused_scms(&scope.for_workspace("acme")),
        vec!["azure_devops", "bitbucket"]
    );
    assert!(super::schedule::refused_scms(&ActiveScmConfig::default()).is_empty());

}
