//! Documented statutory deadlines, checklist definitions, and project-written editable defaults
//! for security incidents and personal data breaches (IAN-98).
//!
//! Sources:
//! - GDPR Regulation (EU) 2016/679, Articles 33(1), 33(2), 33(3), 33(4), 33(5), 34(1), 34(2), 34(3)
//! - EDPB Guidelines 9/2022 on personal data breach notification under GDPR (v2.0, March 2023)
//! - NIST SP 800-61 Rev. 3 (April 2025, CSF 2.0 Community Profile)

pub use crate::audit_engagement::MAX_SELECTIONS;
pub use crate::control_register::PAGE_SIZE;
pub use crate::limits::{BODY_LIMIT, TEXT_MAX, TITLE_MAX};

use super::types::{ChecklistStep, IncidentSeverity, SeverityTierSetting};

/// GDPR Art. 33(1): supervisory authority notification deadline after becoming aware, in hours.
pub(crate) const GDPR_AUTHORITY_DEADLINE_HOURS: i64 = 72;

/// Default editable severity tiers from the 5 Dec 2026 research preset.
/// These are project-written defaults with no external statutory source and are editable per
/// workspace; `initial_response_sla_minutes` starts as `None` ("set by the operator").
pub(crate) fn default_severity_tiers() -> Vec<SeverityTierSetting> {
    vec![
        SeverityTierSetting {
            severity: IncidentSeverity::Critical,
            code: "sev-1".to_owned(),
            label: "Critical".to_owned(),
            criteria: "Confirmed compromise of production infrastructure, unauthorized access to customer or sensitive personal data, active ransomware/destructive event, or total outage of critical services.".to_owned(),
            initial_response_sla_minutes: None,
        },
        SeverityTierSetting {
            severity: IncidentSeverity::High,
            code: "sev-2".to_owned(),
            label: "High".to_owned(),
            criteria: "Compromise of a single non-root user account, lost/stolen endpoint with unconfirmed encryption state, active exploitation attempt with partial impact, or significant degradation of security controls.".to_owned(),
            initial_response_sla_minutes: None,
        },
        SeverityTierSetting {
            severity: IncidentSeverity::Medium,
            code: "sev-3".to_owned(),
            label: "Medium".to_owned(),
            criteria: "Isolated policy violation, contained malware on a single managed device with no lateral movement, or misconfiguration discovered before confirmed unauthorized access.".to_owned(),
            initial_response_sla_minutes: None,
        },
        SeverityTierSetting {
            severity: IncidentSeverity::Low,
            code: "sev-4".to_owned(),
            label: "Low / Security Event".to_owned(),
            criteria: "Blocked phishing attempt, noisy scanner traffic, false-positive alert, or minor operational anomaly with no evidence of unauthorized access or data impact.".to_owned(),
            initial_response_sla_minutes: None,
        },
    ]
}

/// Canonical GDPR Art. 33 supervisory authority notification checklist (6 steps).
pub(crate) const ART33_CHECKLIST_IDS: [&str; 6] = [
    "art33_nature_and_counts",
    "art33_dpo_contact",
    "art33_likely_consequences",
    "art33_measures_taken",
    "art33_delay_reasons",
    "art33_phased_scope",
];

pub(crate) fn art33_checklist_steps() -> Vec<ChecklistStep> {
    vec![
        ChecklistStep {
            id: "art33_nature_and_counts".to_owned(),
            label: "Nature of the personal data breach, including categories and approximate numbers of data subjects and personal data records concerned.".to_owned(),
            citation: "GDPR Art. 33(3)(a)".to_owned(),
        },
        ChecklistStep {
            id: "art33_dpo_contact".to_owned(),
            label: "Name and contact details of the Data Protection Officer or other contact point where more information can be obtained.".to_owned(),
            citation: "GDPR Art. 33(3)(b)".to_owned(),
        },
        ChecklistStep {
            id: "art33_likely_consequences".to_owned(),
            label: "Likely consequences of the personal data breach.".to_owned(),
            citation: "GDPR Art. 33(3)(c)".to_owned(),
        },
        ChecklistStep {
            id: "art33_measures_taken".to_owned(),
            label: "Measures taken or proposed to be taken by the controller to address the breach, including measures to mitigate its possible adverse effects.".to_owned(),
            citation: "GDPR Art. 33(3)(d)".to_owned(),
        },
        ChecklistStep {
            id: "art33_delay_reasons".to_owned(),
            label: "Explicit written reasons for the delay if submitted more than 72 hours after awareness.".to_owned(),
            citation: "GDPR Art. 33(1)".to_owned(),
        },
        ChecklistStep {
            id: "art33_phased_scope".to_owned(),
            label: "Clear indication of initial vs follow-up phase and committed follow-up scope if submitted in phases.".to_owned(),
            citation: "GDPR Art. 33(4)".to_owned(),
        },
    ]
}

/// Canonical GDPR Art. 34 data subject communication checklist (4 steps).
pub(crate) const ART34_CHECKLIST_IDS: [&str; 4] = [
    "art34_plain_language_nature",
    "art34_dpo_contact",
    "art34_likely_consequences",
    "art34_measures_and_advice",
];

pub(crate) fn art34_checklist_steps() -> Vec<ChecklistStep> {
    vec![
        ChecklistStep {
            id: "art34_plain_language_nature".to_owned(),
            label: "Clear and plain language description of the nature of the personal data breach.".to_owned(),
            citation: "GDPR Art. 34(2)".to_owned(),
        },
        ChecklistStep {
            id: "art34_dpo_contact".to_owned(),
            label: "Name and contact details of the Data Protection Officer or other contact point.".to_owned(),
            citation: "GDPR Art. 34(2) / Art. 33(3)(b)".to_owned(),
        },
        ChecklistStep {
            id: "art34_likely_consequences".to_owned(),
            label: "Likely consequences of the breach for the affected individuals.".to_owned(),
            citation: "GDPR Art. 34(2) / Art. 33(3)(c)".to_owned(),
        },
        ChecklistStep {
            id: "art34_measures_and_advice".to_owned(),
            label: "Measures taken or proposed to address the breach and mitigate adverse effects, plus practical protective steps individuals can take.".to_owned(),
            citation: "GDPR Art. 34(2) / Art. 33(3)(d)".to_owned(),
        },
    ]
}
