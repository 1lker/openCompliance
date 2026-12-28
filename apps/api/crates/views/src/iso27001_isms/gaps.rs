use std::collections::HashSet;

use super::{
    IsmsGap, IsmsGapKind, IsmsGapReason, IsmsGapSeverity,
    queries::{LiveRiskStatusRow, TreatmentItemSummaryRow, UnlinkedAnnexARow},
};
use crate::{checks::CheckStatus, framework_packs::readiness::ComputedReadiness};

pub(super) fn build_gaps(
    unlinked_annex_a: Vec<UnlinkedAnnexARow>,
    computed: Option<&ComputedReadiness>,
    live_risks: &[LiveRiskStatusRow],
    treatment_item_rows: &[TreatmentItemSummaryRow],
) -> Vec<IsmsGap> {
    let mut gaps: Vec<IsmsGap> = Vec::new();

    for row in unlinked_annex_a {
        gaps.push(IsmsGap {
            id: format!("annex_a_unlinked:{}", row.identifier),
            kind: IsmsGapKind::AnnexAUnlinked,
            severity: IsmsGapSeverity::High,
            reference_code: Some(row.identifier.clone()),
            title: row.title,
            parent_title: None,
            reason: IsmsGapReason::NoControlMapped,
            requirements: vec![row.identifier.clone()],
            due_on: None,
            target_kind: "soa_entry".to_owned(),
            target_id: row.identifier,
            secondary_id: None,
        });
    }

    if let Some(comp) = computed {
        // 2. Controls with evidence not defined vs missing/stale evidence.
        let mut doc_gap_controls: HashSet<&str> = HashSet::new();
        for doc_gap in &comp.document_gaps {
            doc_gap_controls.insert(doc_gap.control_id.as_str());
            let first_req = doc_gap.requirements.first().cloned();
            gaps.push(IsmsGap {
                id: format!(
                    "annex_a_evidence_doc:{}:{}",
                    doc_gap.control_id, doc_gap.item_id
                ),
                kind: IsmsGapKind::AnnexAEvidenceMissingOrStale,
                severity: IsmsGapSeverity::Medium,
                reference_code: first_req,
                title: doc_gap.name.clone(),
                parent_title: Some(doc_gap.control_title.clone()),
                reason: if doc_gap.state == "stale" {
                    IsmsGapReason::EvidenceItemStale
                } else {
                    IsmsGapReason::EvidenceItemMissing
                },
                requirements: doc_gap.requirements.clone(),
                due_on: None,
                target_kind: "evidence_item".to_owned(),
                target_id: doc_gap.control_id.clone(),
                secondary_id: Some(doc_gap.item_id.clone()),
            });
        }

        for ctrl_gap in &comp.control_gaps {
            let first_req = ctrl_gap.requirements.first().cloned();
            if ctrl_gap.evidence_not_defined {
                gaps.push(IsmsGap {
                    id: format!("annex_a_evidence_not_defined:{}", ctrl_gap.control_id),
                    kind: IsmsGapKind::AnnexAEvidenceNotDefined,
                    severity: IsmsGapSeverity::High,
                    reference_code: first_req,
                    title: ctrl_gap.title.clone(),
                    parent_title: None,
                    reason: IsmsGapReason::EvidenceNotDefined,
                    requirements: ctrl_gap.requirements.clone(),
                    due_on: None,
                    target_kind: "control".to_owned(),
                    target_id: ctrl_gap.control_id.clone(),
                    secondary_id: None,
                });
            } else if ctrl_gap.freshness_state == "never_provided"
                || ctrl_gap.freshness_state == "stale"
                || !doc_gap_controls.contains(ctrl_gap.control_id.as_str())
            {
                gaps.push(IsmsGap {
                    id: format!("annex_a_evidence_control:{}", ctrl_gap.control_id),
                    kind: IsmsGapKind::AnnexAEvidenceMissingOrStale,
                    severity: IsmsGapSeverity::Medium,
                    reference_code: first_req,
                    title: ctrl_gap.title.clone(),
                    parent_title: None,
                    reason: match ctrl_gap.freshness_state {
                        "never_provided" => IsmsGapReason::EvidenceNeverProvided,
                        "stale" => IsmsGapReason::EvidenceStale,
                        _ => IsmsGapReason::EvidenceNotCollected,
                    },
                    requirements: ctrl_gap.requirements.clone(),
                    due_on: None,
                    target_kind: "control".to_owned(),
                    target_id: ctrl_gap.control_id.clone(),
                    secondary_id: None,
                });
            }
        }

        // 3. Failing or unreported checks.
        for chk_gap in &comp.check_gaps {
            let first_req = chk_gap.requirements.first().cloned();
            let reason = if chk_gap.not_reported {
                IsmsGapReason::CheckNotReported
            } else if chk_gap.result == CheckStatus::InsufficientEvidence {
                IsmsGapReason::CheckInsufficientEvidence
            } else {
                IsmsGapReason::CheckFailed
            };
            gaps.push(IsmsGap {
                id: format!("annex_a_check:{}:{}", chk_gap.control_id, chk_gap.check_id),
                kind: IsmsGapKind::AnnexACheckFailed,
                severity: IsmsGapSeverity::High,
                reference_code: first_req,
                title: chk_gap.title.clone(),
                parent_title: Some(chk_gap.control_title.clone()),
                reason,
                requirements: chk_gap.requirements.clone(),
                due_on: None,
                target_kind: "check".to_owned(),
                target_id: chk_gap.check_id.clone(),
                secondary_id: Some(chk_gap.control_id.clone()),
            });
        }

        // 4. Required or linked policies not in force.
        for (index, pol_gap) in comp.policy_gaps.iter().enumerate() {
            let first_req = pol_gap.requirements.first().cloned();
            let (target_kind, target_id) = if let Some(policy_id) = &pol_gap.policy_id {
                ("policy".to_owned(), policy_id.clone())
            } else if let Some(control_id) = pol_gap.control_ids.first() {
                ("control".to_owned(), control_id.clone())
            } else {
                ("policies".to_owned(), String::new())
            };
            let reason = match pol_gap.state {
                "control_not_adopted" => IsmsGapReason::ControlNotAdopted,
                "no_policy_linked" => IsmsGapReason::NoPolicyLinked,
                _ => IsmsGapReason::PolicyNotInForce,
            };
            gaps.push(IsmsGap {
                id: format!("required_policy:{}:{index}", pol_gap.title),
                kind: IsmsGapKind::RequiredPolicyNotInForce,
                severity: if pol_gap.required {
                    IsmsGapSeverity::High
                } else {
                    IsmsGapSeverity::Medium
                },
                reference_code: first_req,
                title: pol_gap.title.clone(),
                parent_title: None,
                reason,
                requirements: pol_gap.requirements.clone(),
                due_on: None,
                target_kind,
                target_id,
                secondary_id: None,
            });
        }
    }

    // 5. Risks without treatment & accepted risks without an approved acceptance.
    for risk in live_risks {
        match risk.treatment_strategy.as_deref() {
            None => {
                gaps.push(IsmsGap {
                    id: format!("risk_no_treatment:{}", risk.risk_id),
                    kind: IsmsGapKind::RiskNoTreatment,
                    severity: IsmsGapSeverity::High,
                    reference_code: Some("6.1.3".to_owned()),
                    title: risk.title.clone(),
                    parent_title: None,
                    reason: IsmsGapReason::NoTreatment,
                    requirements: Vec::new(),
                    due_on: None,
                    target_kind: "risk".to_owned(),
                    target_id: risk.risk_id.to_string(),
                    secondary_id: None,
                });
            }
            Some("accept") if risk.acceptance_state.as_deref() != Some("approved") => {
                let reason = match risk.acceptance_state.as_deref() {
                    Some("pending") => IsmsGapReason::AcceptancePending,
                    Some("rejected") => IsmsGapReason::AcceptanceRejected,
                    Some("withdrawn") => IsmsGapReason::AcceptanceWithdrawn,
                    Some("lapsed") => IsmsGapReason::AcceptanceLapsed,
                    Some("superseded") => IsmsGapReason::AcceptanceSuperseded,
                    Some("review_due") => IsmsGapReason::AcceptanceReviewDue,
                    _ => IsmsGapReason::AcceptanceNotProposed,
                };
                gaps.push(IsmsGap {
                    id: format!("risk_accepted_unapproved:{}", risk.risk_id),
                    kind: IsmsGapKind::RiskAcceptedUnapproved,
                    severity: IsmsGapSeverity::High,
                    reference_code: Some("6.1.3".to_owned()),
                    title: risk.title.clone(),
                    parent_title: None,
                    reason,
                    requirements: Vec::new(),
                    due_on: None,
                    target_kind: "risk".to_owned(),
                    target_id: risk.risk_id.to_string(),
                    secondary_id: None,
                });
            }
            _ => {}
        }
    }

    // 6. Overdue treatment plan items.
    for item in treatment_item_rows {
        if item.overdue {
            gaps.push(IsmsGap {
                id: format!("treatment_item_overdue:{}", item.id),
                kind: IsmsGapKind::TreatmentItemOverdue,
                severity: IsmsGapSeverity::Medium,
                reference_code: Some("8.3".to_owned()),
                title: item.title.clone(),
                parent_title: Some(item.risk_title.clone()),
                reason: IsmsGapReason::TreatmentItemOverdue,
                requirements: Vec::new(),
                due_on: Some(item.due_on),
                target_kind: "risk".to_owned(),
                target_id: item.risk_id.to_string(),
                secondary_id: Some(item.id.to_string()),
            });
        }
    }

    gaps
}
