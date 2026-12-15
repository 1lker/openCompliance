//! Pass, fail and insufficient evidence for `google-cloud.scc-threat-findings-triaged` on
//! hand-written Security Command Center responses, and offline replay of every outcome.

use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};

use super::{
    CRITICAL_TRIAGE_SLA_HOURS, HIGH_TRIAGE_SLA_HOURS, SCC_THREAT_FINDINGS_TRIAGED,
    TRIAGE_MIN_SEVERITY, valid_threat_severity,
};
use crate::{
    connector_contract::{CheckResult, CoverageState, Outcome, portable},
    google_cloud::{
        Parameters,
        collect::{Project, Snapshot},
        essential_eight::{EssentialEightSettings, JUDGES},
        rules::{RULES, results_with_settings},
        source::{Listing, SourceError},
    },
};

const PROJECT: &str = "northwind-prod-421";

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-15T12:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn hours_ago(hours: i64) -> String {
    (now() - Duration::hours(hours)).to_rfc3339()
}

fn project() -> Project {
    Project {
        id: PROJECT.to_owned(),
        name: "Northwind production".to_owned(),
        number: Some("415104041262".to_owned()),
        ancestors: None,
    }
}

fn listing(items: Vec<Value>) -> Listing {
    Listing {
        items,
        ..Listing::default()
    }
}

fn service(name: &str, state: &str) -> Value {
    json!({
        "name": format!("projects/{PROJECT}/locations/global/securityCenterServices/{name}"),
        "intendedEnablementState": state,
        "effectiveEnablementState": state,
        "updateTime": "2026-11-01T00:00:00Z"
    })
}

fn finding(id: &str, severity: &str, created_hours_ago: i64) -> Value {
    json!({
        "finding": {
            "name": format!("projects/{PROJECT}/sources/1/locations/global/findings/{id}"),
            "category": "Persistence: IAM Anomalous Grant",
            "severity": severity,
            "state": "ACTIVE",
            "mute": "UNMUTED",
            "findingClass": "THREAT",
            "resourceName": format!("//cloudresourcemanager.googleapis.com/projects/{PROJECT}"),
            "createTime": hours_ago(created_hours_ago),
            "eventTime": hours_ago(created_hours_ago + 1)
        },
        "resource": { "name": format!("//cloudresourcemanager.googleapis.com/projects/{PROJECT}") }
    })
}

fn snapshot(services: Vec<Value>, findings: Vec<Value>) -> Snapshot {
    let mut snapshot = Snapshot::empty(project());
    snapshot.scc_services = listing(services);
    snapshot.scc_threat_findings = listing(findings);
    snapshot
}

fn detector_on() -> Vec<Value> {
    vec![service("event-threat-detection", "ENABLED")]
}

/// Minimum severity `high`, with 4-hour critical and 24-hour high SLAs.
fn configured() -> EssentialEightSettings {
    EssentialEightSettings::defaults()
        .with_triage_min_severity("high")
        .with_critical_triage_sla_hours(4)
        .with_high_triage_sla_hours(24)
}

fn run(snapshot: &Snapshot, settings: &EssentialEightSettings) -> CheckResult {
    results_with_settings(
        snapshot,
        &Parameters::default(),
        settings,
        now() - Duration::minutes(2),
        now(),
    )
    .into_iter()
    .find(|result| result.collection().rule.id == SCC_THREAT_FINDINGS_TRIAGED.id)
    .expect("the threat triage rule must produce a result")
}

/// Exports the result and replays it offline with the shipped judges.
fn assert_replays(result: &CheckResult) {
    assert!(portable::fits("northwind", result));
    let bundle = portable::export("northwind", result).expect("bundle must export");
    let bytes = serde_json::to_vec(&bundle).expect("bundle must serialize");
    let digest = open_compliance_google_workspace::portable::digest(&bytes);
    portable::verify_judged(bytes.as_slice(), &digest, RULES.iter().copied(), &JUDGES)
        .unwrap_or_else(|err| panic!("threat triage bundle failed replay: {err}"));
}

fn labels(result: &CheckResult) -> Vec<&str> {
    result
        .observations()
        .iter()
        .map(|observation| observation.label.as_str())
        .collect()
}

#[test]
fn findings_inside_their_sla_pass_with_a_detector_on() {
    let result = run(
        &snapshot(
            detector_on(),
            vec![
                finding("a", "CRITICAL", 2),
                finding("b", "HIGH", 20),
                // Below the minimum severity: no SLA applies, even though it is old.
                finding("c", "MEDIUM", 900),
            ],
        ),
        &configured(),
    );
    assert_eq!(result.outcome(), Outcome::Passed, "{:?}", labels(&result));
    assert!(labels(&result).contains(&"Open threat findings"));
    assert!(labels(&result).contains(&"Threat detectors on"));
    assert_replays(&result);

    let empty = run(&snapshot(detector_on(), Vec::new()), &configured());
    assert_eq!(empty.outcome(), Outcome::Passed);
    assert!(labels(&empty).contains(&"No open threat findings"));
    assert_replays(&empty);
}

#[test]
fn a_high_finding_older_than_its_sla_fails_and_names_the_finding() {
    let result = run(
        &snapshot(detector_on(), vec![finding("late", "HIGH", 30)]),
        &configured(),
    );
    assert_eq!(result.outcome(), Outcome::Failed);
    let overdue = result
        .observations()
        .iter()
        .find(|observation| observation.label == "Overdue threat finding")
        .expect("the overdue finding is named");
    assert!(
        overdue.detail.contains("findings/late"),
        "{}",
        overdue.detail
    );
    assert!(overdue.detail.contains("30 hours"), "{}", overdue.detail);
    assert!(overdue.detail.contains("24-hour"), "{}", overdue.detail);
    assert_replays(&result);
}

#[test]
fn muted_inactive_and_non_threat_findings_are_ignored() {
    let mut muted = finding("muted", "HIGH", 300);
    muted["finding"]["mute"] = json!("MUTED");
    let mut inactive = finding("inactive", "CRITICAL", 300);
    inactive["finding"]["state"] = json!("INACTIVE");
    let mut vulnerability = finding("vuln", "CRITICAL", 300);
    vulnerability["finding"]["findingClass"] = json!("VULNERABILITY");
    let result = run(
        &snapshot(detector_on(), vec![muted, inactive, vulnerability]),
        &configured(),
    );
    assert_eq!(result.outcome(), Outcome::Passed, "{:?}", labels(&result));
    assert_replays(&result);
}

#[test]
fn unset_settings_never_pass_and_name_what_to_set() {
    let findings = vec![finding("a", "HIGH", 1)];
    let unset = run(
        &snapshot(detector_on(), findings.clone()),
        &EssentialEightSettings::defaults(),
    );
    assert_eq!(unset.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(unset.blocking_settings(), [TRIAGE_MIN_SEVERITY.key]);
    assert_replays(&unset);

    // Minimum severity set, but the high SLA it covers is not.
    let partial = run(
        &snapshot(detector_on(), findings),
        &EssentialEightSettings::defaults()
            .with_triage_min_severity("high")
            .with_critical_triage_sla_hours(4),
    );
    assert_eq!(partial.outcome(), Outcome::InsufficientEvidence);
    assert_eq!(partial.blocking_settings(), [HIGH_TRIAGE_SLA_HOURS.key]);
    assert_replays(&partial);

    // An overdue critical finding still fails while a lower SLA is unset.
    let overdue = run(
        &snapshot(detector_on(), vec![finding("late", "CRITICAL", 10)]),
        &EssentialEightSettings::defaults()
            .with_triage_min_severity("high")
            .with_critical_triage_sla_hours(4),
    );
    assert_eq!(overdue.outcome(), Outcome::Failed);
    assert!(
        !overdue
            .blocking_settings()
            .contains(&CRITICAL_TRIAGE_SLA_HOURS.key.to_owned())
    );
    assert_replays(&overdue);
}

#[test]
fn unreadable_times_and_unknown_severities_are_insufficient() {
    let mut no_time = finding("no-time", "HIGH", 1);
    no_time["finding"]["createTime"] = json!("yesterday");
    no_time["finding"]["eventTime"] = Value::Null;
    let result = run(&snapshot(detector_on(), vec![no_time]), &configured());
    assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
    assert!(labels(&result).contains(&"Threat finding time unreadable"));
    assert_replays(&result);

    // createTime missing: eventTime is used instead.
    let mut event_only = finding("event-only", "HIGH", 1);
    event_only["finding"]["createTime"] = Value::Null;
    let result = run(&snapshot(detector_on(), vec![event_only]), &configured());
    assert_eq!(result.outcome(), Outcome::Passed, "{:?}", labels(&result));

    let unknown = run(
        &snapshot(
            detector_on(),
            vec![finding("unknown", "SEVERITY_UNSPECIFIED", 1)],
        ),
        &configured(),
    );
    assert_eq!(unknown.outcome(), Outcome::InsufficientEvidence);
    assert!(labels(&unknown).contains(&"Unmapped threat severity"));
    assert_replays(&unknown);
}

#[test]
fn no_detector_on_never_passes() {
    for services in [
        Vec::new(),
        vec![
            service("event-threat-detection", "DISABLED"),
            service("vm-threat-detection", "INGEST_ONLY"),
        ],
    ] {
        let result = run(&snapshot(services, Vec::new()), &configured());
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence);
        assert!(labels(&result).contains(&"No threat detector on"));
        assert_replays(&result);
    }

    // Overdue findings still fail when the services cannot be read.
    let mut unread = snapshot(Vec::new(), vec![finding("late", "CRITICAL", 10)]);
    unread.scc_services = Listing::failed(SourceError::PermissionDenied);
    let result = run(&unread, &configured());
    assert_eq!(result.outcome(), Outcome::Failed);
    assert_replays(&result);

    // VM and Container Threat Detection count as detectors too.
    for detector in ["vm-threat-detection", "container-threat-detection"] {
        let result = run(
            &snapshot(vec![service(detector, "ENABLED")], Vec::new()),
            &configured(),
        );
        assert_eq!(result.outcome(), Outcome::Passed, "{detector}");
    }
}

#[test]
fn an_incomplete_or_refused_listing_never_passes() {
    for gap in [
        SourceError::PaginationGap,
        SourceError::PermissionDenied,
        SourceError::ApiDisabled,
        SourceError::RateLimited,
    ] {
        let mut partial = snapshot(detector_on(), vec![finding("a", "HIGH", 1)]);
        partial.scc_threat_findings.gaps.push(gap);
        let result = run(&partial, &configured());
        assert_eq!(result.outcome(), Outcome::InsufficientEvidence, "{gap:?}");
        assert_ne!(
            result.collection().coverage.state(),
            CoverageState::Complete,
            "{gap:?}"
        );
        assert_replays(&result);
    }
}

#[test]
fn severity_choices_are_the_four_bands() {
    for valid in ["low", "medium", "high", "critical", "HIGH", "Critical"] {
        assert!(valid_threat_severity(valid), "{valid}");
    }
    for invalid in ["", " high", "info", "severity_unspecified", "none"] {
        assert!(!valid_threat_severity(invalid), "{invalid}");
    }
}
