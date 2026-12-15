//! Pass, fail and insufficient evidence for the Essential Contacts and Security Command Center
//! threat detection rules, on hand-written Google responses.

use serde_json::{Value, json};

use super::{ESSENTIAL_CONTACTS_SECURITY, SCC_THREAT_DETECTION_ENABLED, evaluate};
use crate::{
    connector_contract::{CoverageReason, CoverageState, Outcome},
    google_cloud::{
        collect::{Project, Snapshot},
        rules::Evaluation,
        source::{Listing, SourceError},
    },
};

const PROJECT: &str = "northwind-prod-421";
const NUMBER: &str = "415104041262";

fn project(number: Option<&str>) -> Project {
    Project {
        id: PROJECT.to_owned(),
        name: "Northwind production".to_owned(),
        number: number.map(str::to_owned),
        ancestors: None,
    }
}

fn listing(items: Vec<Value>) -> Listing {
    Listing {
        items,
        ..Listing::default()
    }
}

fn contact(email: &str, categories: &[&str], state: &str) -> Value {
    json!({
        "name": format!("organizations/1234/contacts/{email}"),
        "email": email,
        "notificationCategorySubscriptions": categories,
        "languageTag": "en",
        "validationState": state,
        "validateTime": "2026-11-30T09:00:00Z"
    })
}

fn contacts(items: Vec<Value>) -> Evaluation {
    let mut snapshot = Snapshot::empty(project(Some(NUMBER)));
    snapshot.essential_contacts = listing(items);
    evaluate(&ESSENTIAL_CONTACTS_SECURITY, &snapshot).unwrap()
}

fn labels(evaluation: &Evaluation) -> Vec<&'static str> {
    evaluation.facts.iter().map(|fact| fact.label).collect()
}

#[test]
fn a_valid_security_contact_passes_and_an_inherited_all_contact_counts() {
    let direct = contacts(vec![contact(
        "security@northwind.example",
        &["SECURITY"],
        "VALID",
    )]);
    assert_eq!(direct.outcome, Outcome::Passed);
    assert_eq!(direct.coverage.state(), CoverageState::Complete);
    assert_eq!(labels(&direct), ["Security contact"]);
    assert!(
        direct.facts[0]
            .detail
            .contains("security@northwind.example")
    );

    // An organization contact subscribed to ALL is returned by contacts:compute for the project.
    let inherited = contacts(vec![
        contact("billing@northwind.example", &["BILLING"], "VALID"),
        contact("ciso@northwind.example", &["ALL"], "VALID"),
    ]);
    assert_eq!(inherited.outcome, Outcome::Passed);
    assert_eq!(labels(&inherited), ["Security contact"]);
}

#[test]
fn invalid_missing_or_non_security_contacts_fail() {
    let invalid = contacts(vec![contact(
        "old-team@northwind.example",
        &["SECURITY"],
        "INVALID",
    )]);
    assert_eq!(invalid.outcome, Outcome::Failed);
    assert_eq!(
        labels(&invalid),
        ["Security contact not valid", "No valid security contact"]
    );
    assert!(invalid.facts[0].detail.contains("INVALID"));

    let unvalidated = contacts(vec![json!({
        "email": "new@northwind.example",
        "notificationCategorySubscriptions": ["SECURITY"]
    })]);
    assert_eq!(unvalidated.outcome, Outcome::Failed);
    assert!(
        unvalidated.facts[0]
            .detail
            .contains("VALIDATION_STATE_UNSPECIFIED")
    );

    let billing_only = contacts(vec![contact(
        "billing@northwind.example",
        &["BILLING", "TECHNICAL"],
        "VALID",
    )]);
    assert_eq!(billing_only.outcome, Outcome::Failed);
    assert_eq!(labels(&billing_only), ["No valid security contact"]);

    let none = contacts(Vec::new());
    assert_eq!(none.outcome, Outcome::Failed);
    assert_eq!(none.coverage.state(), CoverageState::Complete);
}

#[test]
fn an_unread_contact_list_or_unknown_project_number_never_passes_or_fails() {
    for error in [
        SourceError::ApiDisabled,
        SourceError::PermissionDenied,
        SourceError::RateLimited,
        SourceError::PaginationGap,
    ] {
        let mut snapshot = Snapshot::empty(project(Some(NUMBER)));
        snapshot.essential_contacts = Listing::failed(error);
        let evaluation = evaluate(&ESSENTIAL_CONTACTS_SECURITY, &snapshot).unwrap();
        assert_eq!(
            evaluation.outcome,
            Outcome::InsufficientEvidence,
            "{error:?}"
        );
        assert!(evaluation.coverage.reasons().contains(&error.reason()));
        assert_eq!(labels(&evaluation), ["Not read"]);
    }

    // A contact list cut short by a repeated page token, with only an invalid contact read so
    // far, is insufficient: the unread page may hold a valid one.
    let mut partial = Snapshot::empty(project(Some(NUMBER)));
    partial.essential_contacts = Listing {
        items: vec![contact("old@northwind.example", &["SECURITY"], "INVALID")],
        gaps: vec![SourceError::PaginationGap],
        unreachable: Vec::new(),
    };
    let evaluation = evaluate(&ESSENTIAL_CONTACTS_SECURITY, &partial).unwrap();
    assert_eq!(evaluation.outcome, Outcome::InsufficientEvidence);
    assert_eq!(evaluation.coverage.state(), CoverageState::Partial);

    let mut no_number = Snapshot::empty(project(None));
    no_number.essential_contacts = Listing::failed(SourceError::NotFound);
    let evaluation = evaluate(&ESSENTIAL_CONTACTS_SECURITY, &no_number).unwrap();
    assert_eq!(evaluation.outcome, Outcome::InsufficientEvidence);
    assert_eq!(labels(&evaluation)[0], "Project number unknown");
    assert!(
        evaluation
            .coverage
            .reasons()
            .contains(&CoverageReason::SourceUnavailable)
    );
}

fn service(name: &str, effective: &str) -> Value {
    json!({
        "name": format!("projects/{NUMBER}/locations/global/securityCenterServices/{name}"),
        "intendedEnablementState": "INHERITED",
        "effectiveEnablementState": effective,
        "updateTime": "2026-12-01T08:00:00Z"
    })
}

fn vm(name: &str, status: &str, external_ip: bool) -> Value {
    let access = if external_ip {
        json!([{ "natIP": "203.0.113.10" }])
    } else {
        json!([])
    };
    json!({
        "name": name,
        "status": status,
        "networkInterfaces": [{ "accessConfigs": access }]
    })
}

fn threat(services: Listing, instances: Listing) -> Evaluation {
    let mut snapshot = Snapshot::empty(project(Some(NUMBER)));
    snapshot.scc_services = services;
    snapshot.compute_instances = instances;
    evaluate(&SCC_THREAT_DETECTION_ENABLED, &snapshot).unwrap()
}

#[test]
fn event_and_vm_threat_detection_on_with_running_vms_passes() {
    let evaluation = threat(
        listing(vec![
            service("event-threat-detection", "ENABLED"),
            service("vm-threat-detection", "ENABLED"),
            service("container-threat-detection", "DISABLED"),
        ]),
        listing(vec![
            vm("web-1", "RUNNING", true),
            vm("batch-1", "RUNNING", false),
            vm("old-1", "TERMINATED", true),
        ]),
    );
    assert_eq!(evaluation.outcome, Outcome::Passed);
    assert_eq!(evaluation.coverage.state(), CoverageState::Complete);
    let running = evaluation
        .facts
        .iter()
        .find(|fact| fact.label == "Running VMs")
        .unwrap();
    assert!(running.detail.contains("2 running"));
    assert!(running.detail.contains("1 internet-facing, 1 internal"));
}

#[test]
fn event_threat_detection_off_or_vm_threat_detection_off_with_vms_fails() {
    for state in ["DISABLED", "INGEST_ONLY"] {
        let evaluation = threat(
            listing(vec![
                service("event-threat-detection", state),
                service("vm-threat-detection", "ENABLED"),
            ]),
            listing(Vec::new()),
        );
        assert_eq!(evaluation.outcome, Outcome::Failed, "{state}");
        assert!(labels(&evaluation).contains(&"Threat detection off"));
    }

    let vm_off = threat(
        listing(vec![
            service("event-threat-detection", "ENABLED"),
            service("vm-threat-detection", "DISABLED"),
        ]),
        listing(vec![vm("web-1", "RUNNING", true)]),
    );
    assert_eq!(vm_off.outcome, Outcome::Failed);
    assert!(labels(&vm_off).contains(&"Threat detection off"));
}

#[test]
fn vm_threat_detection_off_without_running_vms_passes() {
    let evaluation = threat(
        listing(vec![
            service("event-threat-detection", "ENABLED"),
            service("vm-threat-detection", "DISABLED"),
        ]),
        listing(vec![vm("old-1", "TERMINATED", false)]),
    );
    assert_eq!(evaluation.outcome, Outcome::Passed);
    assert!(labels(&evaluation).contains(&"No running VMs"));
    assert!(!labels(&evaluation).contains(&"Threat detection off"));
}

#[test]
fn unread_services_standard_tier_or_unknown_vms_are_insufficient() {
    // The Security Center Management API is disabled or the permission is missing.
    for error in [SourceError::ApiDisabled, SourceError::PermissionDenied] {
        let evaluation = threat(Listing::failed(error), listing(Vec::new()));
        assert_eq!(
            evaluation.outcome,
            Outcome::InsufficientEvidence,
            "{error:?}"
        );
        assert!(evaluation.coverage.reasons().contains(&error.reason()));
    }

    // Standard tier lists no threat detection service at all.
    let standard = threat(
        listing(vec![service("security-health-analytics", "ENABLED")]),
        listing(Vec::new()),
    );
    assert_eq!(standard.outcome, Outcome::InsufficientEvidence);
    assert!(labels(&standard).contains(&"Threat detection service not listed"));

    // An unspecified effective state is not read as on or off.
    let unspecified = threat(
        listing(vec![
            service("event-threat-detection", "ENABLEMENT_STATE_UNSPECIFIED"),
            service("vm-threat-detection", "ENABLED"),
        ]),
        listing(Vec::new()),
    );
    assert_eq!(unspecified.outcome, Outcome::InsufficientEvidence);
    assert!(labels(&unspecified).contains(&"Threat detection state unknown"));

    // VM Threat Detection is off and the VM list could not be read.
    let unknown_vms = threat(
        listing(vec![
            service("event-threat-detection", "ENABLED"),
            service("vm-threat-detection", "DISABLED"),
        ]),
        Listing::failed(SourceError::ApiDisabled),
    );
    assert_eq!(unknown_vms.outcome, Outcome::InsufficientEvidence);
    assert!(
        unknown_vms
            .coverage
            .reasons()
            .contains(&CoverageReason::SourceUnavailable)
    );

    // Nothing could be read: the service and VM gaps are both listed, under distinct keys.
    let nothing_read = threat(
        Listing::failed(SourceError::NotFound),
        Listing::failed(SourceError::NotFound),
    );
    assert_eq!(nothing_read.outcome, Outcome::InsufficientEvidence);
    let keys: std::collections::BTreeSet<&str> = nothing_read
        .facts
        .iter()
        .map(|fact| fact.key.as_str())
        .collect();
    assert_eq!(keys.len(), nothing_read.facts.len(), "{keys:?}");

    // With VM Threat Detection on, an unread VM list does not matter.
    let on_anyway = threat(
        listing(vec![
            service("event-threat-detection", "ENABLED"),
            service("vm-threat-detection", "ENABLED"),
        ]),
        Listing::failed(SourceError::ApiDisabled),
    );
    assert_eq!(on_anyway.outcome, Outcome::Passed);

    // A failure stands even when another part could not be decided.
    let failed_and_unknown = threat(
        listing(vec![service("event-threat-detection", "DISABLED")]),
        listing(vec![vm("web-1", "RUNNING", true)]),
    );
    assert_eq!(failed_and_unknown.outcome, Outcome::Failed);
}
