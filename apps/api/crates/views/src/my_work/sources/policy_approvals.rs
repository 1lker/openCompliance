use super::super::{Source, WorkAction, WorkKind};
use crate::route_guard::APPROVE;

/// Show one open review per policy, keeping the workspace queue for unassigned reviews.
/// Named reviewers see only their own pending votes. The everyone view groups pending
/// voters into a single item so pagination by policy ID remains unambiguous.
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
        "{} AND NOT EXISTS (
            SELECT FROM policy_participants a
            WHERE (a.workspace_id,a.policy_id,a.revision)=(policy.workspace_id,policy.id,head.revision)
              AND a.duty='approver'
            GROUP BY a.workspace_id,a.policy_id,a.revision
            HAVING NOT bool_or(a.member_id=$2)
        ) AND NOT EXISTS (
            SELECT FROM policy_votes v WHERE (v.workspace_id,v.policy_id,v.revision,v.member_id)
                =(policy.workspace_id,policy.id,head.revision,$2)
        )",
        everyone()
    )
}

fn everyone() -> String {
    "SELECT policy.id::text AS id,NULL::text AS parent_id,head.revision AS revision,
            NULL::text AS check_id,NULL::text AS evidence_revision_digest,head.title AS title,
            NULL::text AS detail,NULL::date AS due_on,
            (submission.submitted_at AT TIME ZONE 'UTC')::date AS waiting_since,
            NULL::text AS owner_member_id,NULL::boolean AS owner_active,
            FALSE AS can_move_due_date
     FROM program_policies policy
     JOIN LATERAL (
         SELECT revision,title FROM program_policy_revisions
         WHERE (workspace_id,policy_id)=(policy.workspace_id,policy.id) ORDER BY revision DESC LIMIT 1
     ) head ON TRUE
     JOIN program_policy_submissions submission
       ON (submission.workspace_id,submission.policy_id,submission.revision)
          =(policy.workspace_id,policy.id,head.revision)
     WHERE policy.workspace_id=$1 AND policy.retired_at IS NULL
       AND NOT EXISTS (
           SELECT 1 FROM program_policy_reviews review
           WHERE (review.workspace_id,review.policy_id,review.revision)
                 =(policy.workspace_id,policy.id,head.revision)
       )"
    .to_owned()
}
