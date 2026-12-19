//! Pass, fail and insufficient evidence for `google-cloud.scc-threat-findings-triaged` on
//! hand-written Security Command Center responses, and offline replay of every outcome.

use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};

use super::SCC_THREAT_FINDINGS_TRIAGED;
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

#[test]
fn an_incomplete_or_refused_listing_never_passes() {
    let mut failed = snapshot(
        detector_on(),
        vec![
            finding("b", "HIGH", 30),
            finding("a", "HIGH", 48),
            finding("recent", "HIGH", 1),
        ],
    );
    let result = run(&failed, &configured());
    assert_eq!(result.outcome(), Outcome::Failed);
    assert_eq!(
        result
            .failing_resources()
            .iter()
            .map(|r| r.id.clone())
            .collect::<Vec<_>>(),
        ["a", "b"].map(|id| format!("projects/{PROJECT}/sources/1/locations/global/findings/{id}"))
    );
    assert_replays(&result);
    failed
        .scc_threat_findings
        .gaps
        .push(SourceError::PaginationGap);
    let partial = run(&failed, &configured());
    assert_eq!(partial.outcome(), Outcome::Failed);
    assert!(partial.failing_resources().is_empty());
    assert_replays(&partial);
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
