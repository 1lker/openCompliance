use super::super::{Source, WorkAction, WorkKind};
use crate::access::Role;

/// Audit engagements the reviewer is invited to and that have not been revoked. They have no due
/// date: the audit period is the time under review, not a deadline.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::Engagement,
    action: WorkAction::ReviewAudit,
    roles: &[Role::Reviewer],
    items,
};

fn items() -> String {
    "SELECT engagement.id AS id,NULL::text AS parent_id,NULL::int AS revision,NULL::text AS check_id,
            NULL::text AS evidence_revision_digest,engagement.title AS title,NULL::text AS detail,
            NULL::date AS due_on,NULL::date AS waiting_since
     FROM audit_engagements engagement
     JOIN audit_engagement_reviewers reviewer
       ON (reviewer.workspace_id,reviewer.engagement_id)=(engagement.workspace_id,engagement.id)
     WHERE engagement.workspace_id=$1 AND reviewer.member_id=$2 AND engagement.revoked_at IS NULL"
        .to_owned()
}
