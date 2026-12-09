use super::super::{Source, WorkAction, WorkKind};
use crate::{
    control_register::{CONTROL_OWNERS, current_control_definitions, reviews::review_due_on},
    route_guard::OWN_CONTROLS,
};

/// Controls the member owns, governed by the day their next review is due.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::ControlReview,
    action: WorkAction::ReviewControl,
    asks: OWN_CONTROLS,
    grouped: true,
    items,
    everyone_items: Some(everyone),
    no_owner_items: None,
};

fn query(owner_filter: &str) -> String {
    // A control whose latest review left its next review date empty has no review to do.
    // Revising `definition.nextReviewOn` moves the review date only when the control has no review
    // interval and no prior review decided the next review date (`0106_control_reviews.sql`).
    format!(
        "SELECT * FROM (
             SELECT control.id::text AS id,NULL::text AS parent_id,control.revision AS revision,
                    NULL::text AS check_id,NULL::text AS evidence_revision_digest,
                    control.definition->>'title' AS title,NULL::text AS detail,
                    {due_on} AS due_on,NULL::date AS waiting_since,
                    control.definition->>'ownerMemberId' AS owner_member_id,
                    TRUE AS owner_active,
                    (EXISTS (
                        SELECT 1 FROM program_controls pc
                        WHERE (pc.workspace_id,pc.id)=($1,control.id)
                          AND pc.review_interval_months IS NULL
                     ) AND NOT EXISTS (
                        SELECT 1 FROM program_control_reviews r
                        WHERE (r.workspace_id,r.control_id)=($1,control.id)
                          AND r.sets_next_review
                     )) AS can_move_due_date
             FROM ({definitions}) control
             WHERE {owner_filter}
         ) scheduled WHERE scheduled.due_on IS NOT NULL",
        due_on = review_due_on("$1", "control.id", "control.definition"),
        definitions = current_control_definitions(),
    )
}

fn items() -> String {
    query("control.definition->>'ownerMemberId'=$2")
}

fn everyone() -> String {
    query(&format!(
        "EXISTS (SELECT 1 FROM workspace_members member
                 WHERE member.workspace_id=$1
                   AND member.member_id=control.definition->>'ownerMemberId'
                   AND {may_own})",
        may_own = CONTROL_OWNERS.member_sql("member"),
    ))
}
