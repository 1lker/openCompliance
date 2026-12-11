use super::super::{Source, WorkAction, WorkKind};
use crate::route_guard::MANAGE_PROGRAM;

/// Follow-ups an auditor opened on an engagement item that no operator has answered and the
/// auditor has not resolved, while the engagement still takes answers (neither revoked nor
/// completed). The work has no deadline: it waits from the UTC date the auditor asked. The parent
/// is the engagement, whose thread the row opens.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::EngagementFollowUp,
    action: WorkAction::AnswerFollowUp,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items,
    everyone_items: Some(items),
    no_owner_items: None,
};

fn items() -> String {
    "SELECT fu.id::text AS id,fu.engagement_id AS parent_id,NULL::int AS revision,NULL::text AS check_id,
            NULL::text AS evidence_revision_digest,engagement.title AS title,fu.message AS detail,
            NULL::date AS due_on,(fu.recorded_at AT TIME ZONE 'UTC')::date AS waiting_since,
            NULL::text AS owner_member_id,NULL::boolean AS owner_active,FALSE AS can_move_due_date
     FROM audit_engagement_feedback fu
     JOIN audit_engagements engagement
       ON (engagement.workspace_id,engagement.id)=(fu.workspace_id,fu.engagement_id)
     WHERE fu.workspace_id=$1 AND fu.kind='follow_up'
       AND engagement.revoked_at IS NULL AND engagement.completed_at IS NULL
       AND NOT EXISTS (
           SELECT 1 FROM audit_engagement_feedback answer
           WHERE (answer.workspace_id,answer.engagement_id,answer.follow_up_id)
               =(fu.workspace_id,fu.engagement_id,fu.id)
             AND answer.kind IN ('response','resolution')
       )"
    .to_owned()
}
