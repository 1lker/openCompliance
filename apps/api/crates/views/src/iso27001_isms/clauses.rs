use super::{
    ClauseMetric, ClauseRegisterLink, ISMS_CLAUSES, IsmsClauseStatus, Iso27001RiskSummary,
    queries::ClauseRegisterCounts,
};
use crate::{
    control_register::{isms_objectives::IsmsObjectivesSummary, iso27001_soa::Iso27001SoaSummary},
    framework_packs::readiness::ComputedReadiness,
};

pub(super) struct ClauseInputs<'a> {
    pub(super) computed: Option<&'a ComputedReadiness>,
    pub(super) counts: &'a ClauseRegisterCounts,
    pub(super) risk_summary: &'a Iso27001RiskSummary,
    pub(super) soa_summary: &'a Iso27001SoaSummary,
    pub(super) objectives_summary: &'a IsmsObjectivesSummary,
    pub(super) required_policies_missing: i64,
    pub(super) figure_controls_met: i64,
    pub(super) figure_controls_applicable: i64,
    pub(super) treatment_items_open: i64,
    pub(super) treatment_items_in_progress: i64,
    pub(super) treatment_items_completed: i64,
    pub(super) overdue_treatment_item_count: i64,
    pub(super) mitigate_risk_count: usize,
}

pub(super) fn build_clauses(input: ClauseInputs<'_>) -> Vec<IsmsClauseStatus> {
    let ClauseInputs {
        computed,
        counts,
        risk_summary,
        soa_summary,
        objectives_summary,
        required_policies_missing,
        figure_controls_met,
        figure_controls_applicable,
        treatment_items_open,
        treatment_items_in_progress,
        treatment_items_completed,
        overdue_treatment_item_count,
        mitigate_risk_count,
    } = input;

    ISMS_CLAUSES
        .iter()
        .map(|&(clause, title)| {
            let readiness_state =
                computed.and_then(|comp| comp.requirements_by_identifier.get(clause).copied());
            let (metrics, links) = match clause {
                "4" => (
                    vec![
                        ClauseMetric {
                            key: "scope_entries_active".to_owned(),
                            label: "Active scope entries".to_owned(),
                            count: counts.scope_entries_active,
                        },
                        ClauseMetric {
                            key: "scope_entries_total".to_owned(),
                            label: "Total scope entries".to_owned(),
                            count: counts.scope_entries_total,
                        },
                        ClauseMetric {
                            key: "active_scope_periods".to_owned(),
                            label: "Active scope periods".to_owned(),
                            count: counts.active_scope_periods,
                        },
                    ],
                    vec![ClauseRegisterLink {
                        label: "Program scope".to_owned(),
                        view: "program-scope".to_owned(),
                        section: None,
                        count: counts.scope_entries_active,
                    }],
                ),
                "5" => (
                    vec![
                        ClauseMetric {
                            key: "policies_in_force".to_owned(),
                            label: "Policies in force".to_owned(),
                            count: counts.policies_in_force,
                        },
                        ClauseMetric {
                            key: "policies_draft_or_review".to_owned(),
                            label: "Policies not in force".to_owned(),
                            count: counts.policies_draft_or_review,
                        },
                        ClauseMetric {
                            key: "required_policies_missing".to_owned(),
                            label: "Required ISO policies missing".to_owned(),
                            count: required_policies_missing,
                        },
                        ClauseMetric {
                            key: "active_members_total".to_owned(),
                            label: "Workspace members".to_owned(),
                            count: counts.active_members_total,
                        },
                        ClauseMetric {
                            key: "compliance_managers".to_owned(),
                            label: "Compliance managers".to_owned(),
                            count: counts.compliance_managers,
                        },
                        ClauseMetric {
                            key: "administrators".to_owned(),
                            label: "Administrators".to_owned(),
                            count: counts.administrators,
                        },
                        ClauseMetric {
                            key: "control_owners".to_owned(),
                            label: "Control owners".to_owned(),
                            count: counts.control_owners,
                        },
                        ClauseMetric {
                            key: "contributors".to_owned(),
                            label: "Contributors".to_owned(),
                            count: counts.contributors,
                        },
                    ],
                    vec![
                        ClauseRegisterLink {
                            label: "Policies".to_owned(),
                            view: "policies".to_owned(),
                            section: None,
                            count: counts.policies_total,
                        },
                        ClauseRegisterLink {
                            label: "Members & roles".to_owned(),
                            view: "members".to_owned(),
                            section: None,
                            count: counts.active_members_total,
                        },
                    ],
                ),
                "6" => (
                    vec![
                        ClauseMetric {
                            key: "risk_method_documented".to_owned(),
                            label: "Risk assessment method documented".to_owned(),
                            count: i64::from(risk_summary.method_documented),
                        },
                        ClauseMetric {
                            key: "risks_total".to_owned(),
                            label: "Assessed risks".to_owned(),
                            count: risk_summary.total_risks,
                        },
                        ClauseMetric {
                            key: "soa_approved_count".to_owned(),
                            label: "Approved SoA versions".to_owned(),
                            count: soa_summary.approved_count,
                        },
                        ClauseMetric {
                            key: "objectives_active".to_owned(),
                            label: "Active ISMS objectives".to_owned(),
                            count: objectives_summary.active,
                        },
                        ClauseMetric {
                            key: "objectives_met".to_owned(),
                            label: "Met ISMS objectives".to_owned(),
                            count: objectives_summary.met,
                        },
                        ClauseMetric {
                            key: "objectives_total".to_owned(),
                            label: "Total ISMS objectives".to_owned(),
                            count: objectives_summary.total,
                        },
                    ],
                    vec![
                        ClauseRegisterLink {
                            label: "Statement of Applicability".to_owned(),
                            view: "iso27001-isms".to_owned(),
                            section: Some("soa".to_owned()),
                            count: soa_summary.approved_count,
                        },
                        ClauseRegisterLink {
                            label: "Risk register".to_owned(),
                            view: "risk-register".to_owned(),
                            section: None,
                            count: risk_summary.total_risks,
                        },
                    ],
                ),
                "7" => (
                    vec![
                        ClauseMetric {
                            key: "evidence_documents_total".to_owned(),
                            label: "Evidence documents".to_owned(),
                            count: counts.evidence_documents_total,
                        },
                        ClauseMetric {
                            key: "policy_acknowledgements_completed".to_owned(),
                            label: "Completed policy acknowledgements".to_owned(),
                            count: counts.policy_acks_completed,
                        },
                        ClauseMetric {
                            key: "policy_acknowledgements_assigned".to_owned(),
                            label: "Assigned policy acknowledgements".to_owned(),
                            count: counts.policy_acks_assigned,
                        },
                        ClauseMetric {
                            key: "controls_with_owner".to_owned(),
                            label: "Controls with active owner".to_owned(),
                            count: counts.controls_with_owner,
                        },
                    ],
                    vec![
                        ClauseRegisterLink {
                            label: "Evidence documents".to_owned(),
                            view: "evidence-documents".to_owned(),
                            section: None,
                            count: counts.evidence_documents_total,
                        },
                        ClauseRegisterLink {
                            label: "Controls".to_owned(),
                            view: "controls".to_owned(),
                            section: None,
                            count: counts.controls_total,
                        },
                    ],
                ),
                "8" => (
                    vec![
                        ClauseMetric {
                            key: "treatment_items_open".to_owned(),
                            label: "Open treatment plan items".to_owned(),
                            count: treatment_items_open + treatment_items_in_progress,
                        },
                        ClauseMetric {
                            key: "treatment_items_completed".to_owned(),
                            label: "Completed treatment plan items".to_owned(),
                            count: treatment_items_completed,
                        },
                        ClauseMetric {
                            key: "treatment_items_overdue".to_owned(),
                            label: "Overdue treatment plan items".to_owned(),
                            count: overdue_treatment_item_count,
                        },
                        ClauseMetric {
                            key: "risk_snapshots_count".to_owned(),
                            label: "Frozen risk snapshots".to_owned(),
                            count: risk_summary.snapshot_count,
                        },
                        ClauseMetric {
                            key: "requirements_met".to_owned(),
                            label: "ISO requirements met".to_owned(),
                            count: figure_controls_met,
                        },
                        ClauseMetric {
                            key: "requirements_applicable".to_owned(),
                            label: "Applicable ISO requirements".to_owned(),
                            count: figure_controls_applicable,
                        },
                    ],
                    vec![
                        ClauseRegisterLink {
                            label: "Risk assessment & snapshots".to_owned(),
                            view: "iso27001-isms".to_owned(),
                            section: Some("risks".to_owned()),
                            count: risk_summary.snapshot_count,
                        },
                        ClauseRegisterLink {
                            label: "Traceability".to_owned(),
                            view: "iso27001-isms".to_owned(),
                            section: Some("traceability".to_owned()),
                            count: mitigate_risk_count as i64,
                        },
                    ],
                ),
                "9" => (
                    vec![
                        ClauseMetric {
                            key: "internal_audits_total".to_owned(),
                            label: "Internal audits".to_owned(),
                            count: counts.internal_audits_total,
                        },
                        ClauseMetric {
                            key: "internal_audits_completed".to_owned(),
                            label: "Completed internal audits".to_owned(),
                            count: counts.internal_audits_completed,
                        },
                        ClauseMetric {
                            key: "management_reviews_total".to_owned(),
                            label: "Management reviews".to_owned(),
                            count: counts.management_reviews_total,
                        },
                        ClauseMetric {
                            key: "management_reviews_completed".to_owned(),
                            label: "Completed management reviews".to_owned(),
                            count: counts.management_reviews_completed,
                        },
                    ],
                    vec![ClauseRegisterLink {
                        label: "Internal audits & management reviews".to_owned(),
                        view: "internal-audits".to_owned(),
                        section: None,
                        count: counts.internal_audits_total + counts.management_reviews_total,
                    }],
                ),
                "10" => (
                    vec![
                        ClauseMetric {
                            key: "nonconformities_total".to_owned(),
                            label: "Nonconformities & CAPA".to_owned(),
                            count: counts.nonconformities_total,
                        },
                        ClauseMetric {
                            key: "nonconformities_open".to_owned(),
                            label: "Open nonconformities".to_owned(),
                            count: counts.nonconformities_open,
                        },
                        ClauseMetric {
                            key: "nonconformities_overdue".to_owned(),
                            label: "Overdue nonconformities".to_owned(),
                            count: counts.nonconformities_overdue,
                        },
                        ClauseMetric {
                            key: "nonconformities_closed".to_owned(),
                            label: "Closed nonconformities".to_owned(),
                            count: counts.nonconformities_closed,
                        },
                    ],
                    vec![ClauseRegisterLink {
                        label: "Nonconformities & corrective actions".to_owned(),
                        view: "internal-audits".to_owned(),
                        section: None,
                        count: counts.nonconformities_total,
                    }],
                ),
                _ => (Vec::new(), Vec::new()),
            };
            IsmsClauseStatus {
                clause: clause.to_owned(),
                title: title.to_owned(),
                readiness_state,
                metrics,
                links,
            }
        })
        .collect()
}
