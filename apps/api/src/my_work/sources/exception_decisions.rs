use super::super::{Source, WorkAction, WorkKind};
use crate::{access::Role, check_review::exceptions::EXCEPTION_STATE};

/// Exception proposals waiting for an independent decision from a reviewer who may open the
/// check and is neither the proposer nor the owner. A proposal that can no longer be decided is
/// not work (`$9`). The work has no deadline: it is dated by the day the proposal was made, and
/// the reviewer sees how long it has waited.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::ExceptionDecision,
    action: WorkAction::DecideException,
    roles: &[Role::Reviewer],
    items,
};

fn items() -> String {
    format!(
        "SELECT p.id::text AS id,NULL::text AS parent_id,NULL::int AS revision,
                p.check_id AS check_id,p.evidence_revision_digest AS evidence_revision_digest,
                COALESCE(receipt.evidence->>'title',p.check_id) AS title,
                p.reason AS detail,NULL::date AS due_on,(p.proposed_at AT TIME ZONE 'UTC')::date AS waiting_since
         FROM check_exception_proposals p
         LEFT JOIN check_exception_decisions d
           ON (d.workspace_id,d.check_id,d.exception_id)=(p.workspace_id,p.check_id,p.id)
         JOIN review_evidence_receipts receipt
           ON (receipt.workspace_id,receipt.check_id,receipt.evidence_revision_digest)=
              (p.workspace_id,p.check_id,p.evidence_revision_digest)
         WHERE p.workspace_id=$1 AND ({EXCEPTION_STATE})='pending'
           AND p.id <> ALL($9::bigint[])
           AND p.owner_member_id<>$2 AND p.proposed_by_member_id<>$2
           AND EXISTS (
               SELECT 1 FROM review_grants grant_row
               WHERE (grant_row.workspace_id,grant_row.member_id,grant_row.check_id)=($1,$2,p.check_id)
           )"
    )
}
