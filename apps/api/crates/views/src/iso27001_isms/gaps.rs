use std::collections::HashSet;

use super::{
    IsmsGap, IsmsGapKind, IsmsGapSeverity,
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
            title: format!("{} — {}", row.identifier, row.title),
            detail: "Applicable Annex A requirement has no mapped workspace control.".to_owned(),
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
            let state_label = match doc_gap.state {
                "missing" => "missing",
                "stale" => "stale",
                "due_soon" => "due soon",
                "not_applicable" => "not applicable",
                other => other,
            };
            gaps.push(IsmsGap {
                id: format!(
                    "annex_a_evidence_doc:{}:{}",
                    doc_gap.control_id, doc_gap.item_id
                ),
                kind: IsmsGapKind::AnnexAEvidenceMissingOrStale,
                severity: IsmsGapSeverity::Medium,
                reference_code: first_req,
                title: format!("{} — {}", doc_gap.control_title, doc_gap.name),
                detail: format!(
                    "Required evidence item is {state_label} ({}).",
                    doc_gap.requirements.join(", ")
                ),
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
                    title: format!("Evidence not defined — {}", ctrl_gap.title),
                    detail: format!(
                        "Mapped control has no defined evidence items, checks, or evidence ({}).",
                        ctrl_gap.requirements.join(", ")
                    ),
                    target_kind: "control".to_owned(),
                    target_id: ctrl_gap.control_id.clone(),
                    secondary_id: None,
                });
            } else if ctrl_gap.freshness_state == "never_provided"
                || ctrl_gap.freshness_state == "stale"
                || !doc_gap_controls.contains(ctrl_gap.control_id.as_str())
            {
                let state_label = match ctrl_gap.freshness_state {
                    "never_provided" => "never provided",
                    "stale" => "stale",
                    other => other,
                };
                gaps.push(IsmsGap {
                    id: format!("annex_a_evidence_control:{}", ctrl_gap.control_id),
                    kind: IsmsGapKind::AnnexAEvidenceMissingOrStale,
                    severity: IsmsGapSeverity::Medium,
                    reference_code: first_req,
                    title: ctrl_gap.title.clone(),
                    detail: format!(
                        "Control evidence is {state_label} ({}).",
                        ctrl_gap.requirements.join(", ")
                    ),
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
                "custom rule not reported within cadence"
            } else if chk_gap.result == CheckStatus::InsufficientEvidence {
                "insufficient evidence"
            } else {
                "check failed"
            };
            gaps.push(IsmsGap {
                id: format!("annex_a_check:{}:{}", chk_gap.control_id, chk_gap.check_id),
                kind: IsmsGapKind::AnnexACheckFailed,
                severity: IsmsGapSeverity::High,
                reference_code: first_req,
                title: format!("{} — {}", chk_gap.control_title, chk_gap.title),
                detail: format!(
                    "Pinned check holds back {} ({reason}).",
                    chk_gap.requirements.join(", ")
                ),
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
            let detail = match pol_gap.state {
                "control_not_adopted" => format!(
                    "Required policy carrier control is not adopted ({}).",
                    pol_gap.requirements.join(", ")
                ),
                "no_policy_linked" => format!(
                    "No policy is linked to the carrier control ({}).",
                    pol_gap.requirements.join(", ")
                ),
                _ => format!(
                    "Linked policy does not have a published revision in force ({}).",
                    pol_gap.requirements.join(", ")
                ),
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
                detail,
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
                    detail: "Risk has no recorded treatment option.".to_owned(),
                    target_kind: "risk".to_owned(),
                    target_id: risk.risk_id.to_string(),
                    secondary_id: None,
                });
            }
            Some("accept") if risk.acceptance_state.as_deref() != Some("approved") => {
                let state_desc = match risk.acceptance_state.as_deref() {
                    None => "no acceptance proposed",
                    Some("pending") => "acceptance pending approval",
                    Some("rejected") => "acceptance rejected",
                    Some("withdrawn") => "acceptance withdrawn",
                    Some("lapsed") => "acceptance lapsed",
                    Some("superseded") => "acceptance superseded by a newer risk revision",
                    Some("review_due") => "approved acceptance past review date",
                    Some(other) => other,
                };
                gaps.push(IsmsGap {
                    id: format!("risk_accepted_unapproved:{}", risk.risk_id),
                    kind: IsmsGapKind::RiskAcceptedUnapproved,
                    severity: IsmsGapSeverity::High,
                    reference_code: Some("6.1.3".to_owned()),
                    title: risk.title.clone(),
                    detail: format!(
                        "Accepted risk lacks a current approved risk acceptance ({state_desc})."
                    ),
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
                title: format!("{} — {}", item.risk_title, item.title),
                detail: format!(
                    "Treatment item overdue since {} UTC.",
                    item.due_on.format("%-d %b %Y")
                ),
                target_kind: "risk".to_owned(),
                target_id: item.risk_id.to_string(),
                secondary_id: Some(item.id.to_string()),
            });
        }
    }

    gaps
}
