use std::collections::HashMap;

use super::{
    ClauseMetric, ClauseRegisterLink, ISMS_CLAUSES, IsmsClauseStatus, Iso27001RiskSummary,
    in_clause, queries::ClauseRegisterCounts,
};
use crate::{
    control_register::{isms_objectives::IsmsObjectivesSummary, iso27001_soa::Iso27001SoaSummary},
    framework_packs::readiness::{ComputedReadiness, RequirementReadiness},
};

pub(super) struct ClauseInputs<'a> {
    pub(super) computed: Option<&'a ComputedReadiness>,
    pub(super) counts: &'a ClauseRegisterCounts,
    pub(super) risk_summary: &'a Iso27001RiskSummary,
    pub(super) soa_summary: &'a Iso27001SoaSummary,
    pub(super) objectives_summary: &'a IsmsObjectivesSummary,
    pub(super) required_policies_missing: i64,
    pub(super) treatment_items_open: i64,
    pub(super) treatment_items_in_progress: i64,
    pub(super) overdue_treatment_item_count: i64,
    pub(super) mitigate_risk_count: usize,
}

/// Where a clause stands: not met while one of its sub-clauses is not, and not applicable only when
/// every one is.
fn clause_state(
    requirements: &HashMap<String, RequirementReadiness>,
    clause: &str,
) -> Option<RequirementReadiness> {
    let rank = |state: &RequirementReadiness| match state {
        RequirementReadiness::NotApplicable => 0,
        RequirementReadiness::Met => 1,
        RequirementReadiness::DueSoon => 2,
        RequirementReadiness::NotMet => 3,
    };
    requirements
        .iter()
        .filter(|(identifier, _)| in_clause(identifier, clause))
        .map(|(_, state)| *state)
        .max_by_key(rank)
}

pub(super) fn build_clauses(input: ClauseInputs<'_>) -> Vec<IsmsClauseStatus> {
    let ClauseInputs {
        computed,
        counts,
        risk_summary,
        soa_summary,
        objectives_summary,
        required_policies_missing,
        treatment_items_open,
        treatment_items_in_progress,
        overdue_treatment_item_count,
        mitigate_risk_count,
    } = input;

    ISMS_CLAUSES
        .iter()
        .map(|&(clause, title)| {
            let readiness_state =
                computed.and_then(|comp| clause_state(&comp.requirements_by_identifier, clause));
            let (metrics, mut links) = match clause {
                "4" => (
                    vec![
                        ClauseMetric {
                            key: "scope_entries_active".to_owned(),
                            label: "Active scope entries".to_owned(),
                            count: counts.scope_entries_active,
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
                            key: "role_operators".to_owned(),
                            label: "Operators".to_owned(),
                            count: counts.role_operators,
                        },
                        ClauseMetric {
                            key: "role_reviewers".to_owned(),
                            label: "Reviewers".to_owned(),
                            count: counts.role_reviewers,
                        },
                        ClauseMetric {
                            key: "role_testers".to_owned(),
                            label: "Testers".to_owned(),
                            count: counts.role_testers,
                        },
                        ClauseMetric {
                            key: "role_participants".to_owned(),
                            label: "Participants".to_owned(),
                            count: counts.role_participants,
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
                            key: "soa_approved_count".to_owned(),
                            label: "Approved SoA versions".to_owned(),
                            count: soa_summary.approved_count,
                        },
                        ClauseMetric {
                            key: "objectives_met".to_owned(),
                            label: "Met ISMS objectives".to_owned(),
                            count: objectives_summary.met,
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
                            key: "treatment_items_overdue".to_owned(),
                            label: "Overdue treatment plan items".to_owned(),
                            count: overdue_treatment_item_count,
                        },
                        ClauseMetric {
                            key: "risk_snapshots_count".to_owned(),
                            label: "Frozen risk snapshots".to_owned(),
                            count: risk_summary.snapshot_count,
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
                            key: "management_reviews_total".to_owned(),
                            label: "Management reviews".to_owned(),
                            count: counts.management_reviews_total,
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
                            key: "nonconformities_open".to_owned(),
                            label: "Open nonconformities".to_owned(),
                            count: counts.nonconformities_open,
                        },
                        ClauseMetric {
                            key: "nonconformities_overdue".to_owned(),
                            label: "Overdue nonconformities".to_owned(),
                            count: counts.nonconformities_overdue,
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
            let mut register = |kind: &str, label: &str, count| {
                links.push(ClauseRegisterLink {
                    label: label.to_owned(),
                    view: "iso27001-register".to_owned(),
                    section: Some(kind.to_owned()),
                    count,
                });
            };
            match clause {
                "4" => {
                    register("context", "Context issues", counts.context_count);
                    register("parties", "Interested parties", counts.parties_count);
                }
                "5" | "7" => register("roles", "Roles and competence", counts.roles_count),
                "9" => register("metrics", "Measurement metrics", counts.metrics_count),
                _ => {}
            }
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
