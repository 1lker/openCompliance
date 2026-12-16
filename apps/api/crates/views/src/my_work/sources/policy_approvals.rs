use super::super::{Source, WorkAction, WorkKind};
use crate::route_guard::APPROVE;

/// Policies in use whose current revision was submitted for review and that no one has approved or
/// returned yet, waiting since the submission. One row per policy: an earlier revision can no longer
/// be reviewed once a later one exists, and a retired policy is not reviewed at all. Unassigned reviews retain the workspace-wide queue.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::PolicyApproval,
    action: WorkAction::ReviewPolicy,
    asks: APPROVE,
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: None,
};

fn items() -> String {
    format!(
        "{} AND (assigned.member_id IS NULL OR assigned.member_id=$2)",
        everyone()
    )
}

fn everyone() -> String {
    "SELECT policy.id::text AS id,NULL::text AS parent_id,head.revision AS revision,
            NULL::text AS check_id,NULL::text AS evidence_revision_digest,head.title AS title,
            NULL::text AS detail,NULL::date AS due_on,
            (submission.submitted_at AT TIME ZONE 'UTC')::date AS waiting_since,
            assigned.member_id AS owner_member_id,NULL::boolean AS owner_active,
            FALSE AS can_move_due_date
     FROM program_policies policy
     JOIN LATERAL (
         SELECT revision,title FROM program_policy_revisions
         WHERE (workspace_id,policy_id)=(policy.workspace_id,policy.id) ORDER BY revision DESC LIMIT 1
     ) head ON TRUE
     JOIN program_policy_submissions submission
       ON (submission.workspace_id,submission.policy_id,submission.revision)
          =(policy.workspace_id,policy.id,head.revision)
     LEFT JOIN policy_participants assigned
       ON (assigned.workspace_id,assigned.policy_id,assigned.revision)=(policy.workspace_id,policy.id,head.revision)
       AND assigned.duty='approver'
     WHERE NOT EXISTS (SELECT FROM policy_votes v WHERE (v.workspace_id,v.policy_id,v.revision,v.member_id)
          =(policy.workspace_id,policy.id,head.revision,assigned.member_id))
       AND policy.workspace_id=$1 AND policy.retired_at IS NULL
       AND NOT EXISTS (
           SELECT 1 FROM program_policy_reviews review
           WHERE (review.workspace_id,review.policy_id,review.revision)
                 =(policy.workspace_id,policy.id,head.revision)
       )"
    .to_owned()
}
