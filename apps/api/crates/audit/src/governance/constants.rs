//! Canonical constants for ISO/IEC 27001:2022 clauses 9.2, 9.3 and 10.2 governance records.
//!
//! All labels are written fresh for Open Compliance (matching the project-authored playbook
//! `internal-audit-and-management-review.json`); zero copyrighted standard text is copied.
//! Cadence intervals stay null until an operator sets them; corrective action due-date defaults
//! come from `remediation_tasks::constants` (30/30/90/180 days).

/// One canonical clause 9.3.2 management review input definition.
#[derive(Clone, Copy, Debug)]
pub struct AgendaItemDef {
    pub key: &'static str,
    pub label: &'static str,
}

/// The 8 required ISO/IEC 27001:2022 clause 9.3.2 management review agenda inputs, in canonical order.
pub const MANAGEMENT_REVIEW_AGENDA_ITEMS: [AgendaItemDef; 8] = [
    AgendaItemDef {
        key: "prior_actions",
        label: "Follow-up on actions from prior management reviews",
    },
    AgendaItemDef {
        key: "context_and_scope_changes",
        label: "Changes in business context, scope, and interested-party expectations",
    },
    AgendaItemDef {
        key: "performance_and_control_health",
        label: "Program performance, metrics, and control health",
    },
    AgendaItemDef {
        key: "incidents_and_exercises",
        label: "Security incidents, personal data breaches, DSRs, and exercise outcomes",
    },
    AgendaItemDef {
        key: "audit_results_and_nonconformities",
        label: "Internal and external audit results, nonconformities, and corrective actions",
    },
    AgendaItemDef {
        key: "risk_assessment_and_exceptions",
        label: "Risk assessment results, risk treatment plan, and active exceptions",
    },
    AgendaItemDef {
        key: "supplier_security",
        label: "Third-party and supplier security status",
    },
    AgendaItemDef {
        key: "stakeholder_feedback_and_improvement",
        label: "Stakeholder feedback, resource needs, and continual improvement decisions",
    },
];

pub fn is_valid_agenda_key(key: &str) -> bool {
    MANAGEMENT_REVIEW_AGENDA_ITEMS
        .iter()
        .any(|item| item.key == key)
}

pub const CLAUSE_REF_MAX: usize = 64;
pub const MAX_FRAMEWORK_CODES: usize = 20;
pub const MAX_LINKED_IDS: usize = 50;
pub const MAX_ATTENDEES: usize = 50;
pub const MAX_DECISIONS: usize = 50;
pub const MAX_INTERVAL_MONTHS: i32 = 120;
pub const MAX_EFFECTIVENESS_CHECK_DAYS: i32 = 3650;
