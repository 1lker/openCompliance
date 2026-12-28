//! Google Cloud security operations tests: who Google tells about security issues in a project
//! (Essential Contacts) and whether Security Command Center threat detection runs on it.
//!
//! Both rules read with permissions `roles/iam.securityReviewer` already grants, and neither
//! takes a setting. Anything that could not be read keeps a rule from passing.

use serde_json::Value;

use super::{
    collect::{Snapshot, resources::Resources},
    essential_eight::{running_vms, vm_is_internet_facing},
    essential_eight_constants::normalize_enum_upper,
    rules::{Evaluation, Fact, coverage, gap_facts, listed, rule},
};
use crate::connector_contract::{
    Outcome, RuleIdentity,
    catalog::{CatalogRule, RuleVersion},
};

const CONTACTS_SOURCE: &str = "Essential Contacts projects.contacts.compute";
const SCC_SERVICES_SOURCE: &str = "Security Center Management securityCenterServices.list";
const COMPUTE_SOURCE: &str = "Compute Engine instances.aggregatedList";

/// The notification categories that route Google's security notices to a contact.
const SECURITY_CATEGORIES: &[&str] = &["SECURITY", "ALL"];
/// The Security Command Center service that analyses Cloud Logging for threats.
const EVENT_THREAT_DETECTION: &str = "event-threat-detection";
/// The Security Command Center service that scans running Compute Engine VMs for threats.
const VM_THREAT_DETECTION: &str = "vm-threat-detection";
/// The Security Command Center service that watches GKE nodes and containers for threats.
const CONTAINER_THREAT_DETECTION: &str = "container-threat-detection";

/// The Security Command Center threat detectors, by service name and display name.
const THREAT_DETECTORS: &[(&str, &str)] = &[
    (EVENT_THREAT_DETECTION, "Event Threat Detection"),
    (VM_THREAT_DETECTION, "VM Threat Detection"),
    (CONTAINER_THREAT_DETECTION, "Container Threat Detection"),
];

// =========================================================================
// Rule identities
// =========================================================================

pub const ESSENTIAL_CONTACTS_SECURITY: RuleIdentity = rule(
    "google-cloud.essential-contacts-security",
    "google-cloud.essential-contacts-security@1",
    &["essentialcontacts.contacts.list"],
    "gcp-essential-contacts-security",
    "Google Cloud has a verified contact for security notifications",
    "At least one Essential Contact set on the project, or inherited from a folder or the organization above it, is subscribed to SECURITY or ALL notifications and has a VALID email address.",
);

pub const SCC_THREAT_DETECTION_ENABLED: RuleIdentity = rule(
    "google-cloud.scc-threat-detection-enabled",
    "google-cloud.scc-threat-detection-enabled@1",
    &[
        "securitycentermanagement.securityCenterServices.list",
        "compute.instances.list",
    ],
    "gcp-scc-threat-detection-enabled",
    "Security Command Center threat detection is on",
    "Security Command Center Event Threat Detection is effectively enabled on the project, and so is Virtual Machine Threat Detection while Compute Engine VMs run in it.",
);

// =========================================================================
// Catalog definitions
// =========================================================================

pub const CATALOG_ESSENTIAL_CONTACTS_SECURITY: CatalogRule = CatalogRule {
    rule: ESSENTIAL_CONTACTS_SECURITY,
    resource_scope: "The Essential Contacts of each Google Cloud project the connector reads, including contacts inherited from its folders and organization.",
    how_to_fix: "Add an Essential Contact for Security notifications (or All) on the organization, a folder or the project, and make sure the address is valid: Google marks a contact INVALID when mail to it bounces. When evidence is insufficient, enable the Essential Contacts API (essentialcontacts.googleapis.com) and grant the connector's service account Security Reviewer, then run the tests again.",
    versions: &[RuleVersion {
        version: ESSENTIAL_CONTACTS_SECURITY.version,
        checks: "Reads the contacts Google resolves for the project with Essential Contacts contacts:compute for all notification categories, which includes the contacts set on its folders and organization, and looks for one subscribed to SECURITY or ALL whose validation state is VALID. It shows only where Google sends its security notifications, not how the team escalates them.",
        passes_when: "At least one resolved contact is subscribed to SECURITY or ALL notifications and Google reports its address as VALID.",
        fails_when: "No resolved contact is subscribed to SECURITY or ALL notifications, or every such contact is INVALID or not yet validated; each security contact found is listed with its state.",
        insufficient_when: "The project's number could not be read, the Essential Contacts API is not enabled, the service account lacks essentialcontacts.contacts.list, Google limited requests, or the contact list could not be read to its last page. The result names what was not read and does not pass.",
        ..RuleVersion::BASE
    }],
};

pub const CATALOG_SCC_THREAT_DETECTION_ENABLED: CatalogRule = CatalogRule {
    rule: SCC_THREAT_DETECTION_ENABLED,
    resource_scope: "Security Command Center threat detection services and running Compute Engine VMs of each Google Cloud project the connector reads.",
    how_to_fix: "Turn on Event Threat Detection, and Virtual Machine Threat Detection where VMs run, in Security Command Center (Premium or Enterprise tier) for the organization, a folder or the project. When evidence is insufficient, enable the Security Center Management API (securitycentermanagement.googleapis.com) in the project and grant the connector's service account Security Reviewer, then run the tests again.",
    versions: &[RuleVersion {
        version: SCC_THREAT_DETECTION_ENABLED.version,
        checks: "Lists the project's Security Command Center services with the Security Center Management API and reads the effective enablement state of Event Threat Detection and Virtual Machine Threat Detection, and lists Compute Engine VMs to know whether VM Threat Detection is needed. Running VMs are counted as internet-facing (an external IP) or internal.",
        passes_when: "Event Threat Detection is effectively ENABLED, and Virtual Machine Threat Detection is effectively ENABLED or the project runs no Compute Engine VM.",
        fails_when: "Event Threat Detection is not effectively enabled (DISABLED or INGEST_ONLY), or Virtual Machine Threat Detection is not effectively enabled while VMs run.",
        insufficient_when: "The Security Center Management API is not enabled or unreadable, the project's Security Command Center tier does not list a needed service (Standard tier has neither), a service's state is unspecified, or VM Threat Detection is off and the Compute Engine VM list could not be read. The result names what was not read and does not pass. A VM whose status Google does not state counts as running.",
        ..RuleVersion::BASE
    }],
};

// =========================================================================
// Essential Contacts
// =========================================================================

fn upper_list(value: &Value) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(normalize_enum_upper)
        .collect()
}

fn essential_contacts_security(snapshot: &Snapshot) -> Evaluation {
    let listing = &snapshot.essential_contacts;
    let mut gaps = listing.gaps.clone();
    let mut facts = Vec::new();
    if snapshot.project.number.is_none() {
        facts.push(Fact {
            key: "project-number-unknown".to_owned(),
            label: "Project number unknown",
            detail: "Essential Contacts reads a project by its number, and Resource Manager did not return it, so the project's contacts were not read.".to_owned(),
            source: CONTACTS_SOURCE,
        });
    }
    facts.extend(gap_facts(CONTACTS_SOURCE, &gaps));
    let mut valid = 0usize;
    for (index, contact) in listed(listing).enumerate() {
        let categories = upper_list(&contact["notificationCategorySubscriptions"]);
        if !categories
            .iter()
            .any(|category| SECURITY_CATEGORIES.contains(&category.as_str()))
        {
            continue;
        }
        let email = contact["email"]
            .as_str()
            .map(str::trim)
            .filter(|email| !email.is_empty())
            .unwrap_or("an unnamed contact");
        let state = contact["validationState"]
            .as_str()
            .and_then(normalize_enum_upper)
            .unwrap_or_else(|| "VALIDATION_STATE_UNSPECIFIED".to_owned());
        let subscribed = categories.join(", ");
        if state == "VALID" {
            valid += 1;
            let validated = contact["validateTime"]
                .as_str()
                .map(|time| format!(", validated {time}"))
                .unwrap_or_default();
            facts.push(Fact {
                key: format!("security-contact-{index}"),
                label: "Security contact",
                detail: format!("{email} receives {subscribed} notifications (VALID{validated})."),
                source: CONTACTS_SOURCE,
            });
        } else {
            facts.push(Fact {
                key: format!("security-contact-not-valid-{index}"),
                label: "Security contact not valid",
                detail: format!(
                    "{email} is subscribed to {subscribed} notifications, but Google reports its address as {state}."
                ),
                source: CONTACTS_SOURCE,
            });
        }
    }
    let read_in_full = gaps.is_empty() && snapshot.project.number.is_some();
    if valid == 0 && read_in_full {
        facts.push(Fact {
            key: "no-security-contact".to_owned(),
            label: "No valid security contact",
            detail: "No Essential Contact on the project, its folders or its organization is subscribed to SECURITY or ALL notifications with a VALID address.".to_owned(),
            source: CONTACTS_SOURCE,
        });
    }
    if snapshot.project.number.is_none() && gaps.is_empty() {
        gaps.push(super::source::SourceError::NotFound);
    }
    let outcome = if valid > 0 {
        Outcome::Passed
    } else if read_in_full {
        Outcome::Failed
    } else {
        Outcome::InsufficientEvidence
    };
    Evaluation {
        resources: Default::default(),
        outcome,
        coverage: coverage(!listing.items.is_empty(), &gaps),
        facts,
    }
}

// =========================================================================
// Security Command Center threat detection
// =========================================================================

/// The effective state of one Security Command Center service, by the last segment of its
/// resource name (`…/securityCenterServices/{service}`).
fn service_state<'a>(snapshot: &'a Snapshot, service: &str) -> Option<&'a Value> {
    listed(&snapshot.scc_services).find(|item| {
        item["name"]
            .as_str()
            .and_then(|name| name.trim().rsplit('/').next())
            .is_some_and(|last| last.eq_ignore_ascii_case(service))
    })
}

/// The display names of the threat detectors whose effective state is `ENABLED`.
pub(crate) fn enabled_threat_detectors(snapshot: &Snapshot) -> Vec<&'static str> {
    enabled_services(snapshot, THREAT_DETECTORS)
}

/// The services that report vulnerability findings.
/// Source: <https://cloud.google.com/sdk/gcloud/reference/scc/manage/services/list>
const VULNERABILITY_SCANNERS: [(&str, &str); 4] = [
    ("web-security-scanner", "Web Security Scanner"),
    ("vm-manager", "VM Manager"),
    (
        "gce-vulnerability-assessment",
        "Vulnerability Assessment for Google Cloud",
    ),
    ("notebook-security-scanner", "Notebook Security Scanner"),
];

/// The display names of the vulnerability scanners whose effective state is `ENABLED`.
pub(crate) fn enabled_vulnerability_scanners(snapshot: &Snapshot) -> Vec<&'static str> {
    enabled_services(snapshot, &VULNERABILITY_SCANNERS)
}

fn enabled_services(
    snapshot: &Snapshot,
    services: &[(&'static str, &'static str)],
) -> Vec<&'static str> {
    services
        .iter()
        .filter(|(service, _)| {
            service_state(snapshot, service).is_some_and(|item| {
                item["effectiveEnablementState"]
                    .as_str()
                    .and_then(normalize_enum_upper)
                    .as_deref()
                    == Some("ENABLED")
            })
        })
        .map(|(_, display)| *display)
        .collect()
}

enum ServiceVerdict {
    Enabled,
    Off,
    Unknown,
}

fn judge_service(
    snapshot: &Snapshot,
    service: &str,
    display: &str,
    facts: &mut Vec<Fact>,
) -> ServiceVerdict {
    let Some(item) = service_state(snapshot, service) else {
        facts.push(Fact {
            key: format!("service-not-listed-{service}"),
            label: "Threat detection service not listed",
            detail: format!(
                "Security Command Center did not list {display} ({service}) for the project. The Standard tier has no threat detection services; Premium or Enterprise is needed."
            ),
            source: SCC_SERVICES_SOURCE,
        });
        return ServiceVerdict::Unknown;
    };
    let effective = item["effectiveEnablementState"]
        .as_str()
        .and_then(normalize_enum_upper);
    let intended = item["intendedEnablementState"]
        .as_str()
        .and_then(normalize_enum_upper)
        .unwrap_or_else(|| "not stated".to_owned());
    let updated = item["updateTime"]
        .as_str()
        .map(|time| format!(", updated {time}"))
        .unwrap_or_default();
    match effective.as_deref() {
        Some("ENABLED") => {
            facts.push(Fact {
                key: format!("service-on-{service}"),
                label: "Threat detection on",
                detail: format!("{display} is effectively ENABLED (intended {intended}{updated})."),
                source: SCC_SERVICES_SOURCE,
            });
            ServiceVerdict::Enabled
        }
        Some(state @ ("DISABLED" | "INGEST_ONLY")) => {
            facts.push(Fact {
                key: format!("service-off-{service}"),
                label: "Threat detection off",
                detail: format!("{display} is effectively {state} (intended {intended}{updated})."),
                source: SCC_SERVICES_SOURCE,
            });
            ServiceVerdict::Off
        }
        other => {
            facts.push(Fact {
                key: format!("service-state-unknown-{service}"),
                label: "Threat detection state unknown",
                detail: format!(
                    "{display} reports the effective state {} (intended {intended}{updated}).",
                    other.unwrap_or("none")
                ),
                source: SCC_SERVICES_SOURCE,
            });
            ServiceVerdict::Unknown
        }
    }
}

/// The name of VM Threat Detection while it is not on. The test needs it only when a VM runs.
pub(crate) fn vm_threat_detection_not_on(snapshot: &Snapshot) -> Option<&str> {
    if !enabled_services(snapshot, &[(VM_THREAT_DETECTION, "")]).is_empty() {
        return None;
    }
    service_state(snapshot, VM_THREAT_DETECTION)?["name"].as_str()
}

fn scc_threat_detection_enabled(snapshot: &Snapshot) -> Evaluation {
    let services = &snapshot.scc_services;
    let mut gaps = services.gaps.clone();
    let mut facts = gap_facts(SCC_SERVICES_SOURCE, &services.gaps);
    let mut resources = Resources::default();
    let mut failed = false;
    let mut undecided = false;

    match judge_service(
        snapshot,
        EVENT_THREAT_DETECTION,
        "Event Threat Detection",
        &mut facts,
    ) {
        ServiceVerdict::Enabled => {}
        ServiceVerdict::Off => {
            failed = true;
            resources.nested(
                &snapshot.project,
                &["locations", "securityCenterServices"],
                service_state(snapshot, EVENT_THREAT_DETECTION)
                    .and_then(|item| item["name"].as_str()),
            );
        }
        ServiceVerdict::Unknown => undecided = true,
    }

    let vms = running_vms(snapshot);
    let internet_facing = vms.iter().filter(|vm| vm_is_internet_facing(vm)).count();
    let compute_read = snapshot.compute_instances.gaps.is_empty();
    if !vms.is_empty() {
        facts.push(Fact {
            key: "running-vms".to_owned(),
            label: "Running VMs",
            detail: format!(
                "{} running Compute Engine VMs: {internet_facing} internet-facing, {} internal.",
                vms.len(),
                vms.len() - internet_facing
            ),
            source: COMPUTE_SOURCE,
        });
    }
    let mut vm_facts = Vec::new();
    let vm_verdict = judge_service(
        snapshot,
        VM_THREAT_DETECTION,
        "Virtual Machine Threat Detection",
        &mut vm_facts,
    );
    match vm_verdict {
        ServiceVerdict::Enabled => facts.extend(vm_facts),
        _ if !vms.is_empty() => {
            facts.extend(vm_facts);
            match vm_verdict {
                ServiceVerdict::Off => {
                    failed = true;
                    resources.nested(
                        &snapshot.project,
                        &["locations", "securityCenterServices"],
                        service_state(snapshot, VM_THREAT_DETECTION)
                            .and_then(|item| item["name"].as_str()),
                    );
                }
                _ => undecided = true,
            }
        }
        _ if compute_read => {
            facts.push(Fact {
                key: "no-running-vms".to_owned(),
                label: "No running VMs",
                detail: "The project runs no Compute Engine VM, so Virtual Machine Threat Detection is not needed.".to_owned(),
                source: COMPUTE_SOURCE,
            });
        }
        _ => {
            // VM Threat Detection is not on and whether VMs run is unknown.
            facts.extend(vm_facts);
            // Keyed apart from the service listing's own "not-read-N" rows.
            facts.extend(
                gap_facts(COMPUTE_SOURCE, &snapshot.compute_instances.gaps)
                    .into_iter()
                    .map(|fact| Fact {
                        key: format!("compute-{}", fact.key),
                        ..fact
                    }),
            );
            for gap in &snapshot.compute_instances.gaps {
                if !gaps.contains(gap) {
                    gaps.push(*gap);
                }
            }
            undecided = true;
        }
    }

    if undecided {
        resources.unknown();
    }
    let outcome = if failed {
        Outcome::Failed
    } else if undecided {
        Outcome::InsufficientEvidence
    } else {
        Outcome::Passed
    };
    Evaluation {
        resources,
        outcome,
        coverage: coverage(!services.items.is_empty(), &gaps),
        facts,
    }
}

pub(crate) fn evaluate(rule: &RuleIdentity, snapshot: &Snapshot) -> Option<Evaluation> {
    Some(match rule.id {
        id if id == ESSENTIAL_CONTACTS_SECURITY.id => essential_contacts_security(snapshot),
        id if id == SCC_THREAT_DETECTION_ENABLED.id => scc_threat_detection_enabled(snapshot),
        _ => return None,
    })
}

#[cfg(test)]
mod tests;
