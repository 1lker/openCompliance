//! Unit tests for Snyk compliance rules, operator settings, vulnerability feed extraction,
//! offline receipt and portable bundle replay, tamper detection, large-fleet trimming, and secret
//! hygiene.

use std::time::Duration;

use chrono::{Duration as ChronoDuration, Utc};
use serde_json::{Value as JsonValue, json};
use sha2::{Digest, Sha256};
use tokio::time::Instant;

use super::{
    Config, Failure, collect_with_settings,
    model::{
        ExpectedRepository, Inputs, OrgObservationError, Region, SnykIssue, SnykOrg,
        SnykParameters, SnykProject, SnykTarget, SourceError,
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
    test_support::{
        API_TOKEN, FakeSnyk, IGNORE_TRAIL_ID, ISSUE_CRIT_IGNORED_ID, ISSUE_CRIT_OVERDUE_ID,
        ISSUE_HIGH_OVERDUE_ID, ORG_NORTHWIND_ID, ORG_PLATFORM_ID, PROJECT_PAYMENTS_NPM_ID,
        TARGET_PAYMENTS_ID, UNKNOWN_SECRET_SENTINEL, token_file,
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
    let digest = Sha256::digest(serde_json::to_vec(&bundle.record).unwrap());
    bundle.check_id = format!("{}-{digest:x}", result.collection().rule.check_prefix);
    bundle
}

#[tokio::test]
async fn fixture_scanned_and_clean_passes_both_rules_and_replays() {
    let fake = FakeSnyk::start().await;
    fake.scanned_and_clean();
    let (_dir, path) = token_file();
    let config = Config::with_origin_for_test("northwind", Region::Us01, None, fake.origin, path);
    let settings = configured_settings(Some(7), Some(14), Some(30), None);

    let collected =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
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
async fn fixture_scanned_with_ignored_critical_passes_and_records_triage_trail() {
    let fake = FakeSnyk::start().await;
    fake.scanned_with_ignored_critical();
    let (_dir, path) = token_file();
    let config = Config::with_origin_for_test("northwind", Region::Us01, None, fake.origin, path);
    let settings = configured_settings(Some(7), Some(14), Some(30), None);

    let collected =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.monitored.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.sla.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.sla.overdue_critical, 0);
    assert_eq!(collected.receipt.sla.ignored_count, 1);
    assert_eq!(collected.receipt.sla.ignored_critical, 1);
    assert_eq!(collected.receipt.sla.ignored_issues.len(), 1);
    assert_eq!(
        collected.receipt.sla.ignored_issues[0].id,
        ISSUE_CRIT_IGNORED_ID
    );
    assert_eq!(
        collected.receipt.sla.ignored_issues[0].ignore_id.as_deref(),
        Some(IGNORE_TRAIL_ID)
    );
    assert_eq!(
        collected.receipt.replay(),
        Some((Outcome::Passed, Outcome::Passed))
    );

    // Vulnerability feed keeps ignored finding in seen_keys (ignored_upstream = true) so it is
    // never falsely closed as fixed.
    let feed = vulnerability_feed_findings(&collected.receipt.inputs);
    assert_eq!(feed.len(), 1);
    assert!(feed[0].ignored_upstream);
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
    verify_portable_round_trip("northwind", &sla_check, ContractOutcome::Passed);
}

#[tokio::test]
async fn fixture_never_scanned_fails_monitored_and_leaves_sla_insufficient() {
    let fake = FakeSnyk::start().await;
    fake.never_scanned();
    let (_dir, path) = token_file();
    let config = Config::with_origin_for_test("northwind", Region::Us01, None, fake.origin, path);
    let settings = configured_settings(Some(7), Some(14), Some(30), None);

    let collected =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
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

    let collected =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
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

    let collected =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(
        collected.receipt.monitored.scope_source,
        ScopeSource::Parameter
    );
    assert_eq!(collected.receipt.monitored.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.sla.outcome, Outcome::Failed);
    assert_eq!(collected.receipt.sla.open_critical, 2);
    assert_eq!(collected.receipt.sla.overdue_critical, 1);
    assert_eq!(collected.receipt.sla.open_high, 1);
    assert_eq!(collected.receipt.sla.overdue_high, 1);
    assert_eq!(collected.receipt.sla.ignored_count, 1);
    assert_eq!(collected.receipt.sla.open_info, 1);
    assert_eq!(collected.receipt.sla.orphan_issue_count, 0);
    // Overdue findings appear first in deterministic ordering.
    assert!(collected.receipt.sla.open_findings[0].overdue);
    assert_eq!(
        collected.receipt.sla.open_findings[0].id,
        ISSUE_CRIT_OVERDUE_ID
    );
    assert_eq!(
        collected.receipt.sla.open_findings[1].id,
        ISSUE_HIGH_OVERDUE_ID
    );
    assert!(!collected.receipt.sla.open_findings[2].overdue);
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
    let revoked =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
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
    let missing_perm =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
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
    let limited =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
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
    let server_err =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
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
    let empty =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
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

    let collected =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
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
    let collected_unset =
        collect_with_settings(&config, Vec::new(), &all_unset, default_test_deadline()).await;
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
        region: Region::Us01,
        configured_org_id: None,
        observed_at: now,
        parameters: SnykParameters::uniform(Some(7), Some(14), Some(30), Vec::new()),
        expected_repositories: vec![ExpectedRepository {
            provider: "github".to_owned(),
            canonical_slug: "northwind/payments-api".to_owned(),
            display_name: "northwind/payments-api".to_owned(),
            web_url: Some("https://github.com/northwind/payments-api".to_owned()),
        }],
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
    let collected =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;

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

    // Large fleet: 400 repositories and 400 overdue critical findings MUST trim under 64 KiB,
    // prioritize failing observations, and replay cleanly offline!
    let now = Utc::now();
    let mut targets = Vec::with_capacity(400);
    let mut projects = Vec::with_capacity(400);
    let mut issues = Vec::with_capacity(400);
    for idx in 0..400u32 {
        let target_id = format!("22222222-2222-4333-8444-{idx:012}");
        let project_id = format!("33333333-2222-4333-8444-{idx:012}");
        let repo_name = format!("northwind/service-{idx:04}");
        targets.push(SnykTarget {
            id: target_id.clone(),
            org_id: ORG_NORTHWIND_ID.to_owned(),
            display_name: repo_name.clone(),
            url: Some(format!("https://github.com/{repo_name}")),
            is_private: true,
            integration_type: Some("github-cloud-app".to_owned()),
            created_at: Some(now - ChronoDuration::days(60)),
        });
        // Make service-0399 never scanned (inactive) so failing priority is proven even at end!
        projects.push(SnykProject {
            id: project_id.clone(),
            org_id: ORG_NORTHWIND_ID.to_owned(),
            target_id: Some(target_id),
            name: format!("{repo_name}:package.json"),
            status: if idx == 399 { "inactive" } else { "active" }.to_owned(),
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
        if idx < 399 {
            issues.push(SnykIssue {
                id: format!("44444444-2222-4333-8444-{idx:012}"),
                org_id: ORG_NORTHWIND_ID.to_owned(),
                key: format!("SNYK-JS-LARGE-{idx:04}"),
                title: format!("Large-fleet vulnerability finding #{idx:04} with detailed context"),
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
        region: Region::Us01,
        configured_org_id: None,
        observed_at: now,
        parameters: settings.parameters(),
        expected_repositories: Vec::new(),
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
    assert!(
        large_mon
            .observations()
            .iter()
            .any(|obs| obs.label.contains("service-0399")),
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
    let collected =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;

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

    // Permissions setup text names all 3 permissions, Enterprise/Group Viewer, and refuses
    // Organization Collaborator.
    let combined_purposes: String = PERMISSION_PURPOSES
        .iter()
        .map(|(perm, purpose)| format!("{perm}: {purpose}"))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(combined_purposes.contains("org.read"));
    assert!(combined_purposes.contains("org.project.read"));
    assert!(combined_purposes.contains("org.project.snapshot.read"));
    assert!(combined_purposes.contains("Group Viewer"));
    assert!(combined_purposes.contains("Organization Collaborator"));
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
        let collected =
            collect_with_settings(&config, expected, &settings, default_test_deadline()).await;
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
fn multi_org_empty_target_stays_not_decided_when_another_org_targets_or_orgs_failed() {
    let now = Utc::now();
    let settings = configured_settings(Some(7), Some(14), Some(30), None);
    let base_inputs = Inputs {
        region: Region::Us01,
        configured_org_id: None,
        observed_at: now,
        parameters: settings.parameters(),
        expected_repositories: vec![ExpectedRepository {
            provider: "github".to_owned(),
            canonical_slug: "northwind/payments-api".to_owned(),
            display_name: "Northwind/Payments-API".to_owned(),
            web_url: Some("https://github.com/Northwind/Payments-API".to_owned()),
        }],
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
    let collected =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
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
        region: Region::Us01,
        configured_org_id: None,
        observed_at: now,
        parameters: settings.parameters(),
        expected_repositories: Vec::new(),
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
