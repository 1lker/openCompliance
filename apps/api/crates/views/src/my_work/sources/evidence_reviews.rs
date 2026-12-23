use super::super::{Source, WorkAction, WorkKind};
use open_compliance_controls::independence;

use crate::{
    control_register::current_control_definitions,
    control_register::evidence_requests::{
        PINNED_REQUEST_JOINS, pinned_request_fields,
        roles::{OWN_CONTROL_REVIEWERS, WORKSPACE_REVIEWERS},
    },
};

/// Evidence submitted for a request that waits for its review. Members who contribute to the whole
/// workspace review any submission, a control's owner those on their control, and nobody their own
/// while someone else may review it. The work is dated by the day it was submitted.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::EvidenceReview,
    action: WorkAction::ReviewEvidence,
    asks: OWN_CONTROL_REVIEWERS,
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: None,
};

/// SQL predicate: `member`, an expression for a member ID, may review what was submitted.
fn may_review(member: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members holder
                 WHERE holder.workspace_id=$1 AND holder.member_id={member}
                   AND ({workspace} OR ({own} AND holder.member_id=waiting.control_owner)))",
        workspace = WORKSPACE_REVIEWERS.member_sql("holder"),
        own = OWN_CONTROL_REVIEWERS.member_sql("holder"),
    )
}

fn waiting(filter: &str) -> String {
    format!(
        "SELECT waiting.id,waiting.control_id AS parent_id,NULL::int AS revision,NULL::text AS check_id,
                NULL::text AS evidence_revision_digest,waiting.control_title AS title,
                waiting.prompt AS detail,NULL::date AS due_on,waiting.waiting_since,
                NULL::text AS owner_member_id,NULL::boolean AS owner_active,
                FALSE AS can_move_due_date
         FROM (
             SELECT {fields},submission.submitted_by_member_id,
                    (submission.submitted_at AT TIME ZONE 'UTC')::date AS waiting_since,
                    (SELECT current.definition->>'ownerMemberId' FROM ({current}) current
                     WHERE current.id=request.control_id) AS control_owner
             FROM control_evidence_requests request
             {PINNED_REQUEST_JOINS}
             JOIN LATERAL (
                 SELECT attempt,submitted_at,submitted_by_member_id
                 FROM control_evidence_request_submissions latest
                 WHERE (latest.workspace_id,latest.control_id,latest.evidence_request_id)
                       =(request.workspace_id,request.control_id,request.id)
                 ORDER BY latest.attempt DESC LIMIT 1
             ) submission ON TRUE
             WHERE request.workspace_id=$1 AND control.retired_at IS NULL
               AND NOT EXISTS (
                   SELECT 1 FROM control_evidence_request_reviews review
                   WHERE (review.workspace_id,review.control_id,review.evidence_request_id,review.attempt)
                         =(request.workspace_id,request.control_id,request.id,submission.attempt)
               )
         ) waiting
         WHERE {filter}",
        fields = pinned_request_fields(),
        current = current_control_definitions(),
    )
}

fn items() -> String {
    waiting(&format!(
        "{mine} AND ({independent} OR NOT EXISTS (
             SELECT 1 FROM workspace_members other
             WHERE other.workspace_id=$1 AND other.member_id<>$2 AND {another}
         ))",
        mine = may_review("$2"),
        independent = independence::predicate("$1", "waiting.submitted_by_member_id", "$2"),
        another = may_review("other.member_id"),
    ))
}

fn everyone() -> String {
    waiting("TRUE")
}
