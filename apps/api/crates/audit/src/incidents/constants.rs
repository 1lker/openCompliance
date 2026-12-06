//! Documented statutory deadlines, checklist definitions, and project-written editable defaults
//! for security incidents and personal data breaches (IAN-98).
//!
//! Sources:
//! - GDPR Regulation (EU) 2016/679, Articles 33(1), 33(2), 33(3), 33(4), 33(5), 34(1), 34(2), 34(3)
//! - EDPB Guidelines 9/2022 on personal data breach notification under GDPR (v2.0, March 2023)
//! - NIST SP 800-61 Rev. 3 (April 2025, CSF 2.0 Community Profile)
//! - NIS2 Directive (EU) 2022/2555 Art. 23(4)(a) (24-hour early-warning threshold used as the
//!   editable workspace default for the breach due-soon window; flagged for product owner decision)

use super::types::{ChecklistStep, IncidentSeverity, SeverityTierSetting};

/// GDPR Art. 33(1): supervisory authority notification deadline after becoming aware, in hours.
pub const GDPR_AUTHORITY_DEADLINE_HOURS: i64 = 72;

/// Default hours before the 72-hour GDPR Art. 33(1) deadline that count as `due_soon`.
/// Taken from the NIS2 Directive (EU) 2022/2555 Art. 23(4)(a) 24-hour early-warning interval
/// and editable per workspace (1..=71 hours, or null to disable) via `PUT /api/incidents/settings`.
pub const DEFAULT_BREACH_DUE_SOON_HOURS: i32 = 24;

/// Maximum records returned per cursor page, matching `control_register::PAGE_SIZE`.
pub const PAGE_SIZE: usize = 30;

/// Maximum JSON request body size for incident writes (64 KiB).
pub const BODY_LIMIT: usize = 64 * 1024;

/// Maximum length of an incident title.
pub const TITLE_MAX: usize = 160;

/// Maximum length of a timeline summary or follow-up item title.
pub const SUMMARY_MAX: usize = 200;

/// Maximum length of an authority notification or phased update reference.
pub const REFERENCE_MAX: usize = 160;

/// Maximum length of a category label (data subject or personal data category).
pub const CATEGORY_MAX: usize = 120;

/// Maximum length of a DPO / contact point string (Art. 33(3)(b)).
pub const CONTACT_MAX: usize = 500;

/// Maximum length of a completion note or short rationale.
pub const NOTE_MAX: usize = 2000;

/// Maximum length of incident narrative fields (description, timeline body, root cause, reasoning).
pub const NARRATIVE_MAX: usize = 4000;

/// Maximum number of linked scope entries, controls, risks, documents, categories, or follow-ups.
pub const MAX_LIST_ITEMS: usize = 30;

/// Upper bound on approximate data-subject or personal-data-record counts (prevents overflow).
pub const MAX_APPROXIMATE_COUNT: i64 = 1_000_000_000_000;

/// Upper bound on an operator-defined severity response SLA in minutes (30 days).
pub const MAX_SLA_MINUTES: i32 = 30 * 24 * 60;

/// Default editable severity tiers from the 5 Dec 2026 research preset.
/// These are project-written defaults with no external statutory source and are editable per
/// workspace; `initial_response_sla_minutes` starts as `None` ("set by the operator").
pub fn default_severity_tiers() -> Vec<SeverityTierSetting> {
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
pub const ART33_CHECKLIST_IDS: [&str; 6] = [
    "art33_nature_and_counts",
    "art33_dpo_contact",
    "art33_likely_consequences",
    "art33_measures_taken",
    "art33_delay_reasons",
    "art33_phased_scope",
];

pub fn art33_checklist_steps() -> Vec<ChecklistStep> {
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
pub const ART34_CHECKLIST_IDS: [&str; 4] = [
    "art34_plain_language_nature",
    "art34_dpo_contact",
    "art34_likely_consequences",
    "art34_measures_and_advice",
];

pub fn art34_checklist_steps() -> Vec<ChecklistStep> {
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
