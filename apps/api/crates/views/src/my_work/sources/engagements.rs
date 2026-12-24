use super::super::{Source, WorkAction, WorkKind};
use crate::{access::Role, audit_engagement::team_open, route_guard::Admits};

/// Audit engagements the reviewer is on the team of and may work in now. They are due on the last
/// day of the reviewer's access; the audit period is the time under review, not a deadline.
/// Engagements recorded before access windows existed, and open-ended access (the `9999-12-31`
/// sentinel), have no due date.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::Engagement,
    action: WorkAction::ReviewAudit,
    asks: Admits::external(&[Role::Reviewer]),
    grouped: false,
    items,
    everyone_items: None,
    no_owner_items: None,
};

fn items() -> String {
    concat!(
        "SELECT engagement.id AS id,NULL::text AS parent_id,NULL::int AS revision,NULL::text AS check_id,
            NULL::text AS evidence_revision_digest,engagement.title AS title,NULL::text AS detail,
            CASE WHEN engagement.access_ends_on < DATE '9999-12-31' THEN engagement.access_ends_on END AS due_on,
            NULL::timestamptz AS waiting_since,
            reviewer.member_id AS owner_member_id,NULL::boolean AS owner_active,
            FALSE AS can_move_due_date
     FROM audit_engagements engagement
     JOIN audit_engagement_reviewers reviewer
       ON (reviewer.workspace_id,reviewer.engagement_id)=(engagement.workspace_id,engagement.id)
     WHERE engagement.workspace_id=$1 AND reviewer.member_id=$2 AND reviewer.removed_at IS NULL AND ",
        team_open!(engagement)
    )
    .to_owned()
}
