use super::super::{Source, WorkAction, WorkKind};
use crate::route_guard::MANAGE_PROGRAM;

/// Active records of processing activities owned by the member, governed by their next review
/// date (`COALESCE(last_reviewed_on, created_at_utc_date) + review_interval_days`, matching
/// `processing_activities::store`). Retired activities are excluded.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::ProcessingActivity,
    action: WorkAction::OpenProcessingActivity,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items,
};

fn items() -> String {
    "SELECT a.id::text AS id, NULL::text AS parent_id, r.revision AS revision,
            NULL::text AS check_id, NULL::text AS evidence_revision_digest,
            r.name AS title, NULL::text AS detail,
            (COALESCE(r.last_reviewed_on, (a.created_at AT TIME ZONE 'UTC')::date)
                + r.review_interval_days) AS due_on,
            NULL::date AS waiting_since
     FROM processing_activities a
     JOIN processing_activity_current r
       ON (r.workspace_id, r.activity_id) = (a.workspace_id, a.id)
     WHERE a.workspace_id = $1
       AND r.status = 'active'
       AND r.owner_member_id = $2"
        .to_owned()
}
