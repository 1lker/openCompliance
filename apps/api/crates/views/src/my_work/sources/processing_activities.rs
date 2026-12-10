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
    everyone_items: Some(everyone),
    no_owner_items: Some(no_owner),
};

const ACTIVE_OWNER: &str = "EXISTS (SELECT 1 FROM workspace_members owner
    WHERE owner.workspace_id = $1
      AND owner.member_id = r.owner_member_id
      AND owner.role = 'operator')";

fn query(extra: &str) -> String {
    format!(
        "SELECT a.id::text AS id, NULL::text AS parent_id, r.revision AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                r.name AS title, NULL::text AS detail,
                (COALESCE(r.last_reviewed_on, (a.created_at AT TIME ZONE 'UTC')::date)
                    + r.review_interval_days) AS due_on,
                NULL::date AS waiting_since,
                r.owner_member_id AS owner_member_id,
                ({ACTIVE_OWNER}) AS owner_active,
                FALSE AS can_move_due_date
         FROM processing_activities a
         JOIN processing_activity_current r
           ON (r.workspace_id, r.activity_id) = (a.workspace_id, a.id)
         WHERE a.workspace_id = $1
           AND r.status = 'active'{extra}"
    )
}

fn items() -> String {
    query("\n           AND r.owner_member_id = $2")
}

fn everyone() -> String {
    query("")
}

fn no_owner() -> String {
    query(&format!("\n           AND NOT ({ACTIVE_OWNER})"))
}
