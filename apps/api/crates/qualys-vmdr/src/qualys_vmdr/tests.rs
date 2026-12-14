//! Unit tests for Qualys VMDR compliance rules, operator settings, vulnerability feed
//! extraction, offline receipt and portable bundle replay, tamper detection, large-fleet
//! observation bounding, and secret hygiene.

use std::time::Duration;

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use open_compliance_core::canonical_json::sha256_hex;
use serde_json::{Value as JsonValue, json};
use tokio::time::Instant;

use super::{
    Config, collect_with_settings,
    model::{
        DisposedVulnerability, Inputs, QualysDetection, QualysDetectionStatus, QualysDetectionType,
        QualysHost, QualysPlatform, QualysSeverity, QualysVmdrParameters, SourceError,
        VulnerabilityDisposition,
    },
    routes::{CREDENTIAL_SOURCE_HINT, PERMISSION_PURPOSES},
    rules::{
        CATALOG, CRITICAL_DAYS, EXTERNAL_KEY_MAX, FindingSlaStatus, HIGH_DAYS, HostScanStatus,
        IN_SCOPE_HOSTS, JUDGES, Outcome, PARAMETER_INPUTS, PARAMETERS, RULES, Receipt,
        RuleSettings, SCAN_WINDOW_DAYS, SCANNED_PARAMETERS, SCANNED_RULE, SLA_PARAMETERS, SLA_RULE,
        ScopeSource, assess_scanned, assess_sla, detection_external_key, reader_permission_granted,
        scan_complete_for_feed, scanned_result, sla_result, valid_in_scope_host,
        vulnerability_feed_findings,
    },
    store::receipt_rule_decided,
    test_support::{
        FakeQualysVmdr, HOST_WEB_ID, PASSWORD, UNKNOWN_XML_SENTINEL, USERNAME, UV_CRIT_IGNORED,
        UV_CRIT_OVERDUE, UV_HIGH_DISABLED, UV_HIGH_OVERDUE, credential_files,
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
fn static_catalog_parameters_and_permission_metadata_are_consistent() {
    assert_eq!(RULES.len(), 2);
    assert_eq!(CATALOG.len(), 2);
    assert_eq!(PARAMETERS.len(), 2);
    assert_eq!(JUDGES.len(), 2);
    assert_eq!(PARAMETER_INPUTS.len(), 4);
    assert!(!CREDENTIAL_SOURCE_HINT.contains("OPEN_COMPLIANCE_"));
    assert_eq!(PERMISSION_PURPOSES.len(), 1);
    assert!(PERMISSION_PURPOSES[0].0.contains("never Auditor"));

    for rp in PARAMETERS {
        for param in rp.parameters {
            assert!(
                param.default.is_none(),
                "parameter {} must have default: None",
                param.key
            );
        }
    }

    assert!(valid_in_scope_host("prod-web-01.corp.example"));
    assert!(valid_in_scope_host("10.10.1.11"));
    assert!(!valid_in_scope_host("   "));
    assert!(!valid_in_scope_host("bad\nhost"));
    assert!(!valid_in_scope_host(&"a".repeat(257)));
}

#[tokio::test]
async fn fixture_scanned_and_clean_passes_both_rules_feeds_register_and_replays() {
    let fake = FakeQualysVmdr::start().await;
    fake.scanned_and_clean();
    let (_dir, user_path, pass_path) = credential_files();
    let config = Config::with_origin_for_test(
        "northwind",
        QualysPlatform::Us1,
        fake.origin,
        user_path,
        pass_path,
    );
    let settings = configured_settings(Some(7), Some(14), Some(30), None);

    let collected =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;

    assert_eq!(collected.failure, None);
    assert_eq!(collected.health.state, HealthState::Verified);
    assert_eq!(collected.receipt.scanned.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.scanned.coverage, CoverageState::Complete);
    assert_eq!(collected.receipt.scanned.in_scope_hosts, 2);
    assert_eq!(collected.receipt.scanned.scanned_recent, 2);
    assert_eq!(collected.receipt.sla.outcome, Outcome::Passed);
    assert_eq!(collected.receipt.sla.coverage, CoverageState::Complete);
    assert_eq!(collected.receipt.sla.open_low, 1);
    assert_eq!(collected.receipt.sla.fixed_count, 1);
    assert!(collected.receipt.sla.latest_closure_at.is_some());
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
        reader_permission_granted(&collected.receipt.inputs, collected.failure),
        Some(true)
    );

    // Feed contains only the open Low Confirmed detection (not Fixed, Info, or Practice).
    let feed = vulnerability_feed_findings(&collected.receipt.inputs);
    assert_eq!(feed.len(), 1);
    assert_eq!(feed[0].severity, FeedSeverity::Low);
    assert_eq!(feed[0].severity_scale, Some("qualitative"));
    assert_eq!(feed[0].references, vec!["QID-38173"]);
    assert!(!feed[0].ignored_upstream);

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

#[tokio::test]
async fn fixture_overdue_findings_upstream_ignore_and_open_compliance_dispositions() {
    let fake = FakeQualysVmdr::start().await;
    let (_dir, user_path, pass_path) = credential_files();
    let config = Config::with_origin_for_test(
        "northwind",
        QualysPlatform::Us1,
        fake.origin.clone(),
        user_path,
        pass_path,
    );
    let settings = configured_settings(Some(7), Some(14), Some(30), None);

    // 1. Overdue critical and high fail SLA while hosts-scanned passes.
    fake.critical_and_high_past_deadline();
    let overdue =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
    assert_eq!(overdue.receipt.scanned.outcome, Outcome::Passed);
    assert_eq!(overdue.receipt.sla.outcome, Outcome::Failed);
    assert_eq!(overdue.receipt.sla.overdue_critical, 1);
    assert_eq!(overdue.receipt.sla.overdue_high, 1);
    assert_eq!(overdue.receipt.sla.open_critical, 2);
    assert_eq!(overdue.receipt.sla.open_high, 1);

    // 2. Active Open Compliance dispositions exclude both overdue findings -> SLA passes!
    let dispositions = vec![
        DisposedVulnerability {
            external_key: format!("qualys_vmdr:US1:{HOST_WEB_ID}:{UV_CRIT_OVERDUE}"),
            disposition: VulnerabilityDisposition::Accepted,
        },
        DisposedVulnerability {
            external_key: format!("qualys_vmdr:US1:{HOST_WEB_ID}:{UV_HIGH_OVERDUE}"),
            disposition: VulnerabilityDisposition::FalsePositive,
        },
    ];
    let disposed_run =
        collect_with_settings(&config, dispositions, &settings, default_test_deadline()).await;
    assert_eq!(disposed_run.receipt.sla.outcome, Outcome::Passed);
    assert_eq!(disposed_run.receipt.sla.disposed_count, 2);
    assert!(
        disposed_run
            .receipt
            .sla
            .open_findings
            .iter()
            .any(|f| f.status == FindingSlaStatus::Accepted)
    );
    assert!(
        disposed_run
            .receipt
            .sla
            .open_findings
            .iter()
            .any(|f| f.status == FindingSlaStatus::FalsePositive)
    );

    // 3. Upstream IS_IGNORED=1 and IS_DISABLED=1 WITHOUT Open Compliance approval still FAIL!
    fake.upstream_ignored_and_disabled();
    let upstream =
        collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
    assert_eq!(upstream.receipt.scanned.outcome, Outcome::Passed);
    assert_eq!(upstream.receipt.sla.outcome, Outcome::Failed);
    assert_eq!(upstream.receipt.sla.overdue_critical, 1);
    assert_eq!(upstream.receipt.sla.overdue_high, 1);
    assert_eq!(upstream.receipt.sla.ignored_upstream_count, 1);
    assert_eq!(upstream.receipt.sla.disabled_upstream_count, 1);
    let feed = vulnerability_feed_findings(&upstream.receipt.inputs);
    assert_eq!(feed.len(), 2);
    assert!(feed.iter().any(|f| {
        f.external_key == format!("qualys_vmdr:US1:{HOST_WEB_ID}:{UV_CRIT_IGNORED}")
            && f.ignored_upstream
    }));
    assert!(feed.iter().any(|f| {
        f.external_key == format!("qualys_vmdr:US1:{HOST_WEB_ID}:{UV_HIGH_DISABLED}")
            && !f.ignored_upstream
    }));
}

#[tokio::test]
async fn fixture_failure_modes_fail_closed_and_never_mark_scan_complete_for_feed() {
    let fake = FakeQualysVmdr::start().await;
    let (_dir, user_path, pass_path) = credential_files();
    let config = Config::with_origin_for_test(
        "northwind",
        QualysPlatform::Us2,
        fake.origin.clone(),
        user_path,
        pass_path,
    );
    let settings = configured_settings(Some(7), Some(14), Some(30), None);

    for (label, setup, expected_health, expected_perm) in [
        (
            "xml_1901_auditor",
            FakeQualysVmdr::auditor_role_xml_1901 as fn(&FakeQualysVmdr),
            HealthState::Degraded,
            Some(false),
        ),
        (
            "http_403",
            FakeQualysVmdr::auditor_role_http_403 as fn(&FakeQualysVmdr),
            HealthState::Degraded,
            Some(false),
        ),
        (
            "http_401",
            FakeQualysVmdr::auth_refused_401 as fn(&FakeQualysVmdr),
            HealthState::Revoked,
            None,
        ),
        (
            "http_429",
            FakeQualysVmdr::rate_limited_429 as fn(&FakeQualysVmdr),
            HealthState::Degraded,
            None,
        ),
        (
            "http_409_concurrency_1960",
            FakeQualysVmdr::rate_limited_409_concurrency_1960 as fn(&FakeQualysVmdr),
            HealthState::Degraded,
            None,
        ),
        (
            "xxe_doctype",
            FakeQualysVmdr::xxe_doctype_payload as fn(&FakeQualysVmdr),
            HealthState::Degraded,
            None,
        ),
        (
            "malformed_xml",
            FakeQualysVmdr::malformed_xml_payload as fn(&FakeQualysVmdr),
            HealthState::Degraded,
            None,
        ),
        (
            "cross_origin_1980",
            FakeQualysVmdr::cross_origin_1980 as fn(&FakeQualysVmdr),
            HealthState::Degraded,
            Some(true),
        ),
    ] {
        setup(&fake);
        let run =
            collect_with_settings(&config, Vec::new(), &settings, default_test_deadline()).await;
        assert_eq!(
            run.receipt.scanned.outcome,
            Outcome::InsufficientEvidence,
            "{label}: scanned must be insufficient_evidence"
        );
        assert_eq!(
            run.receipt.sla.outcome,
            Outcome::InsufficientEvidence,
            "{label}: sla must be insufficient_evidence"
        );
        assert!(
            !scan_complete_for_feed(&run.receipt.inputs, run.failure),
            "{label}: scan_complete_for_feed must be false"
        );
        assert_eq!(run.health.state, expected_health, "{label}: health state");
        assert_eq!(
            reader_permission_granted(&run.receipt.inputs, run.failure),
            expected_perm,
            "{label}: reader_permission_granted"
        );
    }
}

#[test]
fn in_scope_hosts_multi_record_worst_case_missing_and_decoupled_feed() {
    let now = Utc::now();
    let inputs = Inputs {
        platform: QualysPlatform::Us1,
        observed_at: now,
        parameters: QualysVmdrParameters::uniform(
            Some(7),
            Some(14),
            Some(30),
            vec![
                "PROD-APP-01.corp.example".to_owned(),
                "missing-host.corp.example".to_owned(),
            ],
        ),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        hosts_error: None,
        detections_error: None,
        hosts: vec![
            // Two records share the same FQDN: cloud/network record is fresh, agent record is stale!
            QualysHost {
                id: "1".to_owned(),
                ip: Some("10.0.0.1".to_owned()),
                dns: Some("prod-app-01.corp.example".to_owned()),
                netbios: None,
                os: None,
                tracking_method: Some("IP".to_owned()),
                qg_hostid: None,
                last_vm_scanned_at: Some(now - ChronoDuration::hours(4)),
                last_vm_auth_scanned_at: None,
                last_vuln_scan_at: None,
                last_detection_scan_at: None,
                last_scan_at: Some(now - ChronoDuration::hours(4)),
            },
            QualysHost {
                id: "2".to_owned(),
                ip: Some("10.0.0.1".to_owned()),
                dns: Some("prod-app-01.corp.example".to_owned()),
                netbios: None,
                os: None,
                tracking_method: Some("QAGENT".to_owned()),
                qg_hostid: Some("agent-uuid-2".to_owned()),
                last_vm_scanned_at: Some(now - ChronoDuration::days(20)),
                last_vm_auth_scanned_at: None,
                last_vuln_scan_at: None,
                last_detection_scan_at: None,
                last_scan_at: Some(now - ChronoDuration::days(20)),
            },
            // Out-of-scope host with an open finding — feed MUST still include it!
            QualysHost {
                id: "3".to_owned(),
                ip: Some("10.0.0.99".to_owned()),
                dns: Some("out-of-scope.corp.example".to_owned()),
                netbios: None,
                os: None,
                tracking_method: Some("IP".to_owned()),
                qg_hostid: None,
                last_vm_scanned_at: Some(now - ChronoDuration::hours(2)),
                last_vm_auth_scanned_at: None,
                last_vuln_scan_at: None,
                last_detection_scan_at: None,
                last_scan_at: Some(now - ChronoDuration::hours(2)),
            },
        ],
        detections: vec![QualysDetection {
            host_id: "3".to_owned(),
            host_ip: Some("10.0.0.99".to_owned()),
            host_dns: Some("out-of-scope.corp.example".to_owned()),
            unique_vuln_id: Some("7777".to_owned()),
            qid: "38111".to_owned(),
            title: None,
            detection_type: QualysDetectionType::Confirmed,
            severity_level: Some(5),
            qds: Some(95),
            severity: QualysSeverity::Critical,
            status: QualysDetectionStatus::Active,
            first_found: Some(now - ChronoDuration::days(50)),
            last_found: Some(now - ChronoDuration::hours(2)),
            last_fixed: None,
            last_test: None,
            port: Some(443),
            protocol: Some("tcp".to_owned()),
            is_ignored: false,
            is_disabled: false,
        }],
    };

    let scanned = assess_scanned(&inputs);
    assert_eq!(scanned.scope_source, ScopeSource::Parameter);
    assert_eq!(scanned.outcome, Outcome::Failed);
    assert_eq!(scanned.missing_from_scanner, 1);
    assert_eq!(scanned.stale_scan, 1);
    assert!(
        scanned
            .hosts
            .iter()
            .any(|h| h.name == "missing-host.corp.example"
                && h.scan_status == HostScanStatus::MissingFromScanner)
    );
    assert!(
        scanned
            .hosts
            .iter()
            .any(|h| h.name == "prod-app-01.corp.example" && h.scan_status == HostScanStatus::Stale)
    );

    // Out-of-scope finding does not fail SLA for in_scope_hosts, but IS present in feed!
    let sla = assess_sla(&inputs);
    assert_eq!(sla.overdue_critical, 0);
    let feed = vulnerability_feed_findings(&inputs);
    assert_eq!(feed.len(), 1);
    assert_eq!(feed[0].external_key, "qualys_vmdr:US1:3:7777");
}

#[test]
fn failed_takes_precedence_over_setting_not_set_and_partial_host_errors() {
    let now = Utc::now();

    // 1. scan_window_days unset, all hosts have timestamps -> SettingNotSet.
    let unset_window = Inputs {
        platform: QualysPlatform::Us1,
        observed_at: now,
        parameters: QualysVmdrParameters::uniform(None, Some(14), Some(30), Vec::new()),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        hosts_error: None,
        detections_error: None,
        hosts: vec![QualysHost {
            id: "1".to_owned(),
            ip: Some("10.0.0.1".to_owned()),
            dns: Some("web-1".to_owned()),
            netbios: None,
            os: None,
            tracking_method: None,
            qg_hostid: None,
            last_vm_scanned_at: Some(now - ChronoDuration::hours(2)),
            last_vm_auth_scanned_at: None,
            last_vuln_scan_at: None,
            last_detection_scan_at: None,
            last_scan_at: Some(now - ChronoDuration::hours(2)),
        }],
        detections: Vec::new(),
    };
    let scanned_unset = assess_scanned(&unset_window);
    assert_eq!(scanned_unset.outcome, Outcome::InsufficientEvidence);
    assert_eq!(scanned_unset.missing_parameters, vec!["scan_window_days"]);
    assert!(
        scanned_unset
            .coverage_reasons
            .contains(&CoverageReason::SettingNotSet)
    );

    // 2. scan_window_days unset, BUT a host is never_scanned -> Failed takes precedence!
    let mut never_with_unset = unset_window.clone();
    never_with_unset.hosts[0].last_scan_at = None;
    never_with_unset.hosts[0].last_vm_scanned_at = None;
    let scanned_failed = assess_scanned(&never_with_unset);
    assert_eq!(scanned_failed.outcome, Outcome::Failed);
    let settings_unset = configured_settings(None, Some(14), Some(30), None);
    let check_failed = scanned_result(
        "northwind",
        &never_with_unset,
        &scanned_failed,
        &settings_unset.scanned,
        now,
    );
    verify_portable_round_trip("northwind", &check_failed, ContractOutcome::Failed);

    // 3. critical_days unset while high_days is set and a high finding is overdue -> Failed!
    let mut mixed_sla = unset_window.clone();
    mixed_sla.parameters = QualysVmdrParameters::uniform(Some(7), None, Some(14), Vec::new());
    mixed_sla.detections = vec![
        QualysDetection {
            host_id: "1".to_owned(),
            host_ip: Some("10.0.0.1".to_owned()),
            host_dns: Some("web-1".to_owned()),
            unique_vuln_id: Some("c1".to_owned()),
            qid: "1".to_owned(),
            title: None,
            detection_type: QualysDetectionType::Confirmed,
            severity_level: Some(5),
            qds: Some(95),
            severity: QualysSeverity::Critical,
            status: QualysDetectionStatus::Active,
            first_found: Some(now - ChronoDuration::days(1)),
            last_found: None,
            last_fixed: None,
            last_test: None,
            port: None,
            protocol: None,
            is_ignored: false,
            is_disabled: false,
        },
        QualysDetection {
            host_id: "1".to_owned(),
            host_ip: Some("10.0.0.1".to_owned()),
            host_dns: Some("web-1".to_owned()),
            unique_vuln_id: Some("h1".to_owned()),
            qid: "2".to_owned(),
            title: None,
            detection_type: QualysDetectionType::Confirmed,
            severity_level: Some(4),
            qds: Some(75),
            severity: QualysSeverity::High,
            status: QualysDetectionStatus::Active,
            first_found: Some(now - ChronoDuration::days(30)),
            last_found: None,
            last_fixed: None,
            last_test: None,
            port: None,
            protocol: None,
            is_ignored: false,
            is_disabled: false,
        },
    ];
    let sla_mixed = assess_sla(&mixed_sla);
    assert_eq!(sla_mixed.outcome, Outcome::Failed);
    let mixed_settings = configured_settings(Some(7), None, Some(14), None);
    let mixed_check = sla_result(
        "northwind",
        &mixed_sla,
        &sla_mixed,
        &mixed_settings.sla,
        now,
    );
    verify_portable_round_trip("northwind", &mixed_check, ContractOutcome::Failed);

    // 4. hosts_error = Unavailable while detections returned an overdue critical -> SLA still Fails!
    let mut partial_host_err = mixed_sla.clone();
    partial_host_err.hosts.clear();
    partial_host_err.hosts_error = Some(SourceError::Unavailable);
    partial_host_err.parameters =
        QualysVmdrParameters::uniform(Some(7), Some(14), Some(14), Vec::new());
    let sla_partial = assess_sla(&partial_host_err);
    assert_eq!(sla_partial.outcome, Outcome::Failed);
    assert_eq!(sla_partial.coverage, CoverageState::Partial);
    assert!(!scan_complete_for_feed(&partial_host_err, None));
}

#[test]
fn external_key_caps_deterministically_and_deduplication_preserves_worst_case() {
    let long_uid = "u".repeat(220);
    let now = Utc::now();
    let base = QualysDetection {
        host_id: "1001".to_owned(),
        host_ip: Some("10.0.0.1".to_owned()),
        host_dns: Some("web-1".to_owned()),
        unique_vuln_id: Some(long_uid),
        qid: "38173".to_owned(),
        title: None,
        detection_type: QualysDetectionType::Confirmed,
        severity_level: Some(4),
        qds: Some(75),
        severity: QualysSeverity::High,
        status: QualysDetectionStatus::Active,
        first_found: Some(now - ChronoDuration::days(5)),
        last_found: None,
        last_fixed: None,
        last_test: None,
        port: Some(443),
        protocol: Some("tcp".to_owned()),
        is_ignored: false,
        is_disabled: false,
    };
    let key = detection_external_key(QualysPlatform::Ksa1, &base);
    assert!(key.starts_with("qualys_vmdr:KSA1:"));
    assert!(key.chars().count() <= EXTERNAL_KEY_MAX);
    assert_eq!(key, detection_external_key(QualysPlatform::Ksa1, &base));

    // Fallback without UNIQUE_VULN_ID uses port/protocol.
    let mut no_uid = base.clone();
    no_uid.unique_vuln_id = None;
    assert_eq!(
        detection_external_key(QualysPlatform::Eu3, &no_uid),
        "qualys_vmdr:EU3:1001:qid-38173:443/tcp"
    );

    // Deduplication keeps earliest first_found and highest severity.
    let mut dup_older_crit = no_uid.clone();
    dup_older_crit.severity = QualysSeverity::Critical;
    dup_older_crit.first_found = Some(now - ChronoDuration::days(40));
    dup_older_crit.is_ignored = true;

    let inputs = Inputs {
        platform: QualysPlatform::Eu3,
        observed_at: now,
        parameters: QualysVmdrParameters::uniform(Some(7), Some(14), Some(30), Vec::new()),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        hosts_error: None,
        detections_error: None,
        hosts: vec![QualysHost {
            id: "1001".to_owned(),
            ip: Some("10.0.0.1".to_owned()),
            dns: Some("web-1".to_owned()),
            netbios: None,
            os: None,
            tracking_method: None,
            qg_hostid: None,
            last_vm_scanned_at: Some(now - ChronoDuration::hours(1)),
            last_vm_auth_scanned_at: None,
            last_vuln_scan_at: None,
            last_detection_scan_at: None,
            last_scan_at: Some(now - ChronoDuration::hours(1)),
        }],
        detections: vec![no_uid, dup_older_crit],
    };
    let sla = assess_sla(&inputs);
    assert_eq!(sla.open_critical, 1);
    assert_eq!(sla.open_high, 0);
    assert_eq!(sla.overdue_critical, 1);
    assert_eq!(sla.ignored_upstream_count, 1);
    let feed = vulnerability_feed_findings(&inputs);
    assert_eq!(feed.len(), 1);
    assert_eq!(feed[0].severity, FeedSeverity::Critical);
    assert!(feed[0].ignored_upstream);
}

#[test]
fn large_fleet_fits_64kib_replays_offline_and_rejects_tampering() {
    let now = Utc::now();
    let mut hosts = Vec::with_capacity(250);
    let mut detections = Vec::with_capacity(500);
    for idx in 0..250u32 {
        let host_id = format!("{}", 200_000 + idx);
        hosts.push(QualysHost {
            id: host_id.clone(),
            ip: Some(format!("10.20.{}.{}", idx / 254, (idx % 254) + 1)),
            dns: Some(format!("prod-host-{idx:03}.corp.example")),
            netbios: None,
            os: Some("Ubuntu Linux 24.04".to_owned()),
            tracking_method: Some("QAGENT".to_owned()),
            qg_hostid: None,
            last_vm_scanned_at: Some(now - ChronoDuration::hours(6)),
            last_vm_auth_scanned_at: None,
            last_vuln_scan_at: None,
            last_detection_scan_at: None,
            last_scan_at: Some(now - ChronoDuration::hours(6)),
        });
        for j in 0..2u32 {
            detections.push(QualysDetection {
                host_id: host_id.clone(),
                host_ip: Some(format!("10.20.{}.{}", idx / 254, (idx % 254) + 1)),
                host_dns: Some(format!("prod-host-{idx:03}.corp.example")),
                unique_vuln_id: Some(format!("{idx}-{j}")),
                qid: format!("{}", 380_000 + j),
                title: Some(format!("Large fleet finding {idx}-{j}")),
                detection_type: QualysDetectionType::Confirmed,
                severity_level: Some(5),
                qds: Some(95),
                severity: QualysSeverity::Critical,
                status: QualysDetectionStatus::Active,
                first_found: Some(now - ChronoDuration::days(45)),
                last_found: Some(now - ChronoDuration::hours(6)),
                last_fixed: None,
                last_test: None,
                port: Some(443),
                protocol: Some("tcp".to_owned()),
                is_ignored: false,
                is_disabled: false,
            });
        }
    }

    let settings = configured_settings(Some(7), Some(14), Some(30), None);
    let inputs = Inputs {
        platform: QualysPlatform::Us1,
        observed_at: now,
        parameters: settings.parameters(),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        hosts_error: None,
        detections_error: None,
        hosts,
        detections,
    };
    let receipt = Receipt::new(inputs);
    assert_eq!(receipt.scanned.outcome, Outcome::Passed);
    assert_eq!(receipt.sla.outcome, Outcome::Failed);
    assert_eq!(receipt.sla.overdue_critical, 500);
    assert_eq!(receipt.replay(), Some((Outcome::Passed, Outcome::Failed)));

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

    // Tampering with judged summary or outcome must be rejected by replay_judged!
    let tampered_sla = readdressed_bundle("northwind", &sla_check, |record| {
        record["outcome"] = json!("passed");
    });
    assert!(tampered_sla.replay_judged(RULES, &JUDGES).is_err());

    let tampered_count = readdressed_bundle("northwind", &scanned_check, |record| {
        record["judged"]["neverScanned"] = json!(1);
    });
    assert!(tampered_count.replay_judged(RULES, &JUDGES).is_err());

    // Changing scan_window_days invalidates receipt_rule_decided only when it alters decision,
    // without mutating historical receipts.
    assert!(receipt_rule_decided(
        &receipt,
        "passed",
        "failed",
        &settings,
        SCANNED_RULE.id
    ));
    assert!(receipt_rule_decided(
        &receipt,
        "passed",
        "failed",
        &settings,
        SLA_RULE.id
    ));
    let unset_settings = configured_settings(None, Some(14), Some(30), None);
    assert!(!receipt_rule_decided(
        &receipt,
        "passed",
        "failed",
        &unset_settings,
        SCANNED_RULE.id
    ));
    assert!(!receipt_rule_decided(
        &receipt,
        "passed",
        "failed",
        &unset_settings,
        SLA_RULE.id
    ));

    // Zero secret or raw results sentinel leakage in exported bundles.
    let exported =
        serde_json::to_string(&portable::export("northwind", &sla_check).unwrap()).unwrap();
    assert!(!exported.contains(USERNAME));
    assert!(!exported.contains(PASSWORD));
    assert!(!exported.contains(UNKNOWN_XML_SENTINEL));
}

#[test]
fn empty_host_inventory_never_marks_scan_complete_and_fixed_short_hostname_matches() {
    let now = Utc::now();
    let empty_hosts = Inputs {
        platform: QualysPlatform::Us1,
        observed_at: now,
        parameters: QualysVmdrParameters::uniform(Some(7), Some(14), Some(30), Vec::new()),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        hosts_error: None,
        detections_error: None,
        hosts: Vec::new(),
        detections: Vec::new(),
    };
    assert!(!scan_complete_for_feed(&empty_hosts, None));
    assert_eq!(
        assess_scanned(&empty_hosts).outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(
        assess_sla(&empty_hosts).outcome,
        Outcome::InsufficientEvidence
    );

    // When asset/host/ fails and in_scope_hosts uses a short hostname, fixed detections still
    // match consistently with open detections.
    let mut partial_fixed = empty_hosts;
    partial_fixed.hosts_error = Some(SourceError::Unavailable);
    partial_fixed.parameters =
        QualysVmdrParameters::uniform(Some(7), Some(14), Some(30), vec!["prod-web-01".to_owned()]);
    partial_fixed.detections.push(QualysDetection {
        host_id: "1001".to_owned(),
        host_ip: Some("10.10.1.11".to_owned()),
        host_dns: Some("prod-web-01.corp.example".to_owned()),
        unique_vuln_id: Some("8888".to_owned()),
        qid: "38173".to_owned(),
        title: None,
        detection_type: QualysDetectionType::Confirmed,
        severity_level: Some(5),
        qds: Some(95),
        severity: QualysSeverity::Critical,
        status: QualysDetectionStatus::Fixed,
        first_found: Some(now - ChronoDuration::days(20)),
        last_found: Some(now - ChronoDuration::days(5)),
        last_fixed: Some(now - ChronoDuration::days(1)),
        last_test: None,
        port: Some(443),
        protocol: Some("tcp".to_owned()),
        is_ignored: false,
        is_disabled: false,
    });
    let sla = assess_sla(&partial_fixed);
    assert_eq!(sla.fixed_count, 1);
    assert!(sla.latest_closure_at.is_some());
}

#[test]
fn missing_first_found_status_is_distinct_from_deadline_unset_and_ordered_before_it() {
    fn make_detection(
        uid: &str,
        qid: &str,
        severity: QualysSeverity,
        first_found: Option<DateTime<Utc>>,
        last_found: Option<DateTime<Utc>>,
    ) -> QualysDetection {
        let (severity_level, qds) = match severity {
            QualysSeverity::Critical => (5, 95),
            _ => (4, 75),
        };
        QualysDetection {
            host_id: "1001".to_owned(),
            host_ip: Some("10.10.1.11".to_owned()),
            host_dns: Some("prod-web-01.corp.example".to_owned()),
            unique_vuln_id: Some(uid.to_owned()),
            qid: qid.to_owned(),
            title: None,
            detection_type: QualysDetectionType::Confirmed,
            severity_level: Some(severity_level),
            qds: Some(qds),
            severity,
            status: QualysDetectionStatus::Active,
            first_found,
            last_found,
            last_fixed: None,
            last_test: None,
            port: Some(443),
            protocol: Some("tcp".to_owned()),
            is_ignored: false,
            is_disabled: false,
        }
    }

    let now = Utc::now();
    let recent_scan = Some(now - ChronoDuration::hours(2));
    let fresh_host = QualysHost {
        id: "1001".to_owned(),
        ip: Some("10.10.1.11".to_owned()),
        dns: Some("prod-web-01.corp.example".to_owned()),
        netbios: None,
        os: None,
        tracking_method: Some("QAGENT".to_owned()),
        qg_hostid: None,
        last_vm_scanned_at: recent_scan,
        last_vm_auth_scanned_at: None,
        last_vuln_scan_at: None,
        last_detection_scan_at: None,
        last_scan_at: recent_scan,
    };

    // 1. Configured critical/high deadlines + missing FIRST_FOUND_DATETIME must emit
    //    FindingSlaStatus::MissingFirstFound (never DeadlineUnset) and replay cleanly.
    let missing_ff_inputs = Inputs {
        platform: QualysPlatform::Us1,
        observed_at: now,
        parameters: QualysVmdrParameters::uniform(Some(7), Some(14), Some(30), Vec::new()),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        hosts_error: None,
        detections_error: None,
        hosts: vec![fresh_host.clone()],
        detections: vec![
            make_detection(
                "crit-no-ff",
                "38101",
                QualysSeverity::Critical,
                None,
                recent_scan,
            ),
            make_detection(
                "high-no-ff",
                "38102",
                QualysSeverity::High,
                None,
                recent_scan,
            ),
        ],
    };
    let missing_ff_receipt = Receipt::new(missing_ff_inputs);
    assert_eq!(
        missing_ff_receipt.sla.outcome,
        Outcome::InsufficientEvidence
    );
    assert_eq!(missing_ff_receipt.sla.missing_first_found_count, 2);
    let findings = &missing_ff_receipt.sla.open_findings;
    assert_eq!(findings.len(), 2);
    for (finding, expected_deadline) in findings.iter().zip([Some(14), Some(30)]) {
        assert_eq!(finding.status, FindingSlaStatus::MissingFirstFound);
        assert_eq!(finding.first_found, None);
        assert_eq!(finding.age_days, None);
        assert_eq!(finding.deadline_days, expected_deadline);
        assert_eq!(
            serde_json::to_value(finding.status).unwrap(),
            json!("missing_first_found")
        );
    }
    assert_eq!(
        missing_ff_receipt.replay(),
        Some((Outcome::Passed, Outcome::InsufficientEvidence))
    );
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

    // 2. Mixed statuses prove MissingFirstFound stays distinct from DeadlineUnset and sorts
    //    deterministically: PastDeadline -> MissingFirstFound -> DeadlineUnset -> WithinDeadline.
    let mixed_inputs = Inputs {
        platform: QualysPlatform::Us1,
        observed_at: now,
        parameters: QualysVmdrParameters::uniform(Some(7), None, Some(30), Vec::new()),
        register_dispositions: Vec::new(),
        missing_permissions: Vec::new(),
        hosts_error: None,
        detections_error: None,
        hosts: vec![fresh_host],
        detections: vec![
            make_detection(
                "high-within",
                "38201",
                QualysSeverity::High,
                Some(now - ChronoDuration::days(3)),
                recent_scan,
            ),
            make_detection(
                "crit-deadline-unset",
                "38202",
                QualysSeverity::Critical,
                Some(now - ChronoDuration::days(5)),
                recent_scan,
            ),
            make_detection(
                "high-missing-ff",
                "38203",
                QualysSeverity::High,
                None,
                recent_scan,
            ),
            make_detection(
                "high-overdue",
                "38204",
                QualysSeverity::High,
                Some(now - ChronoDuration::days(45)),
                recent_scan,
            ),
        ],
    };
    let mixed_sla = assess_sla(&mixed_inputs);
    assert_eq!(mixed_sla.outcome, Outcome::Failed);
    assert_eq!(mixed_sla.overdue_high, 1);
    assert_eq!(mixed_sla.missing_first_found_count, 1);
    let statuses: Vec<FindingSlaStatus> =
        mixed_sla.open_findings.iter().map(|f| f.status).collect();
    assert_eq!(
        statuses,
        vec![
            FindingSlaStatus::PastDeadline,
            FindingSlaStatus::MissingFirstFound,
            FindingSlaStatus::DeadlineUnset,
            FindingSlaStatus::WithinDeadline,
        ]
    );
    assert_eq!(mixed_sla.open_findings[1].deadline_days, Some(30));
    assert_eq!(mixed_sla.open_findings[2].deadline_days, None);
    assert_eq!(
        serde_json::to_value(mixed_sla.open_findings[2].status).unwrap(),
        json!("deadline_unset")
    );
}
