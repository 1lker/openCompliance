use super::super::{Source, WorkAction, WorkKind};
use crate::access::Role;

/// Policy revisions submitted for review that no operator has approved or returned yet, waiting
/// since their submission. Every operator is asked.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::PolicyApproval,
    action: WorkAction::ReviewPolicy,
    roles: &[Role::Operator],
    grouped: false,
    items,
};

fn items() -> String {
    "SELECT submission.policy_id::text AS id,NULL::text AS parent_id,submission.revision AS revision,
            NULL::text AS check_id,NULL::text AS evidence_revision_digest,revision.title AS title,
            NULL::text AS detail,NULL::date AS due_on,
            (submission.submitted_at AT TIME ZONE 'UTC')::date AS waiting_since
     FROM program_policy_submissions submission
     JOIN program_policy_revisions revision
       ON (revision.workspace_id,revision.policy_id,revision.revision)
          =(submission.workspace_id,submission.policy_id,submission.revision)
     WHERE submission.workspace_id=$1
       AND NOT EXISTS (
           SELECT 1 FROM program_policy_reviews review
           WHERE (review.workspace_id,review.policy_id,review.revision)
                 =(submission.workspace_id,submission.policy_id,submission.revision)
       )"
    .to_owned()
}
