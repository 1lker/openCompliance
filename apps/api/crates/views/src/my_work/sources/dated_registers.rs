use super::{
    super::{Source, WorkAction, WorkKind},
    current_owner, owned_or_stuck,
};
use crate::route_guard::MANAGE_PROGRAM;

/// The next review of an AI system in the governance register, until it is retired.
pub(super) const AI_SYSTEMS: Source = Source {
    kind: WorkKind::AiSystemReview,
    action: WorkAction::ReviewGovernanceRecord,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: || governance("ai_system", &owned_or_stuck("latest.owner_member_id")),
    everyone_items: Some(|| governance("ai_system", "")),
    no_owner_items: Some(|| governance("ai_system", &stuck("latest.owner_member_id"))),
};

/// The next review of a legal or contractual obligation, until it is retired.
pub(super) const OBLIGATIONS: Source = Source {
    kind: WorkKind::ObligationReview,
    action: WorkAction::ReviewGovernanceRecord,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: || governance("obligation", &owned_or_stuck("latest.owner_member_id")),
    everyone_items: Some(|| governance("obligation", "")),
    no_owner_items: Some(|| governance("obligation", &stuck("latest.owner_member_id"))),
};

/// The next review of a process in the business impact analysis, until it is retired.
pub(super) const PROCESSES: Source = Source {
    kind: WorkKind::ProcessReview,
    action: WorkAction::ReviewGovernanceRecord,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: || governance("process", &owned_or_stuck("latest.owner_member_id")),
    everyone_items: Some(|| governance("process", "")),
    no_owner_items: Some(|| governance("process", &stuck("latest.owner_member_id"))),
};

/// The review date of the latest data protection impact assessment of an active processing activity.
pub(super) const DPIAS: Source = Source {
    kind: WorkKind::DpiaReview,
    action: WorkAction::ReviewPrivacyAssessment,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: || dpias(&owned_or_stuck("latest.owner_member_id")),
    everyone_items: Some(|| dpias("")),
    no_owner_items: Some(|| dpias(&stuck("latest.owner_member_id"))),
};

/// The review date of the latest transfer assessment of a vendor that has not ended.
pub(super) const TRANSFERS: Source = Source {
    kind: WorkKind::TransferAssessmentReview,
    action: WorkAction::ReviewPrivacyAssessment,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: || transfers(&owned_or_stuck("latest.owner_member_id")),
    everyone_items: Some(|| transfers("")),
    no_owner_items: Some(|| transfers(&stuck("latest.owner_member_id"))),
};

/// Open actions a management review decided, by their due date.
pub(super) const MANAGEMENT_REVIEW_ACTIONS: Source = Source {
    kind: WorkKind::ManagementReviewAction,
    action: WorkAction::CompleteManagementReviewAction,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: || review_actions(&owned_or_stuck("latest.owner_member_id")),
    everyone_items: Some(|| review_actions("")),
    no_owner_items: Some(|| review_actions(&stuck("latest.owner_member_id"))),
};

fn stuck(column: &str) -> String {
    format!(" AND NOT ({})", current_owner(column))
}

/// One row for each record of `latest`, which selects id, parent_id, title, detail, due_on and
/// owner_member_id.
fn dated(latest: &str, filter: &str) -> String {
    let active = current_owner("latest.owner_member_id");
    format!(
        "SELECT latest.id::text AS id,latest.parent_id,NULL::int AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,latest.title AS title,
                latest.detail,latest.due_on,NULL::timestamptz AS waiting_since,
                latest.owner_member_id AS owner_member_id,({active}) AS owner_active,
                FALSE AS can_move_due_date
         FROM ({latest}) latest
         WHERE latest.due_on IS NOT NULL{filter}"
    )
}

fn governance(kind: &str, filter: &str) -> String {
    dated(
        &format!(
            "SELECT record.record_id AS id,NULL::text AS parent_id,record.title,NULL::text AS detail,
                    (record.details->>'nextReview')::date AS due_on,record.owner_member_id
             FROM (SELECT DISTINCT ON (g.record_id) g.* FROM governance_revisions g
                   WHERE g.workspace_id=$1 AND g.kind='{kind}'
                   ORDER BY g.record_id,g.revision DESC) record
             WHERE record.details->>'status' IS DISTINCT FROM 'retired'"
        ),
        filter,
    )
}

/// SQL rank of an assessment version: one that was approved or marked for an update keeps its review
/// date until the next such version, so a saved draft does not hide a review that is due.
const DECIDED: &str = "(assessment.fields->>'status' NOT IN ('draft','in_review'))";

fn dpias(filter: &str) -> String {
    dated(
        &format!(
            "SELECT DISTINCT ON (assessment.activity_id)
                    first_value(assessment.id) OVER (
                        PARTITION BY assessment.activity_id ORDER BY assessment.version DESC) AS id,
                    NULL::text AS parent_id,activity.name AS title,NULL::text AS detail,
                    (assessment.fields->>'reviewDate')::date AS due_on,
                    assessment.fields->>'ownerId' AS owner_member_id
             FROM privacy_assessment_versions assessment
             JOIN LATERAL (
                 SELECT r.name,r.status FROM processing_activity_revisions r
                 WHERE (r.workspace_id,r.activity_id)=(assessment.workspace_id,assessment.activity_id)
                 ORDER BY r.revision DESC LIMIT 1
             ) activity ON activity.status='active'
             WHERE assessment.workspace_id=$1 AND assessment.kind='dpia'
             ORDER BY assessment.activity_id,{DECIDED} DESC,assessment.version DESC"
        ),
        filter,
    )
}

fn transfers(filter: &str) -> String {
    dated(
        &format!(
            "SELECT DISTINCT ON (version.first_id)
                    first_value(assessment.id) OVER (
                        PARTITION BY version.first_id ORDER BY assessment.id DESC) AS id,
                    NULL::text AS parent_id,vendor.name AS title,NULL::text AS detail,
                    (assessment.fields->>'reviewDate')::date AS due_on,
                    assessment.fields->>'ownerId' AS owner_member_id
             FROM (
                 WITH RECURSIVE versions AS (
                     SELECT t.id,t.id AS first_id FROM vendor_transfer_assessments t
                     WHERE t.workspace_id=$1 AND t.previous_id IS NULL
                     UNION ALL
                     SELECT next.id,versions.first_id FROM vendor_transfer_assessments next
                     JOIN versions ON (next.workspace_id,next.previous_id)=($1,versions.id)
                 )
                 SELECT id,first_id FROM versions
             ) version
             JOIN privacy_assessment_versions assessment
               ON (assessment.workspace_id,assessment.kind,assessment.id)=($1,'transfer',version.id)
             JOIN vendor_current vendor
               ON (vendor.workspace_id,vendor.vendor_id)=(assessment.workspace_id,assessment.vendor_id)
              AND vendor.status<>'ended'
             ORDER BY version.first_id,{DECIDED} DESC,assessment.id DESC"
        ),
        filter,
    )
}

fn review_actions(filter: &str) -> String {
    dated(
        "SELECT action.id,action.review_id::text AS parent_id,action.title,NULL::text AS detail,
                action.due_on,action.owner_member_id
         FROM management_review_actions action
         WHERE action.workspace_id=$1 AND action.status='open'",
        filter,
    )
}
