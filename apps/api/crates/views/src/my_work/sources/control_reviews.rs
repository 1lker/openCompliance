use super::super::{Source, WorkAction, WorkKind};
use crate::{
    control_register::{
        CONTROL_OWNERS, current_control_definitions,
        reviews::{review_due_date_movable, review_due_on},
    },
    route_guard::OWN_CONTROLS,
};

/// Controls the member owns, governed by the day their next review is due. In team scopes,
/// includes controls whose owner left so scheduled review dates keep their urgency and match
/// Overview.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::ControlReview,
    action: WorkAction::ReviewControl,
    asks: OWN_CONTROLS,
    grouped: true,
    items,
    everyone_items: Some(everyone),
    no_owner_items: Some(no_owner),
};

fn active_owner_sql() -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members member
                 WHERE member.workspace_id=$1
                   AND member.member_id=control.definition->>'ownerMemberId'
                   AND {may_own})",
        may_own = CONTROL_OWNERS.member_sql("member"),
    )
}

fn query(owner_filter: &str) -> String {
    // A control whose latest review left its next review date empty has no review to do.
    // Revising `definition.nextReviewOn` moves the review date only when the control has no
    // effective review interval and no prior review decided the next review date.
    format!(
        "SELECT * FROM (
             SELECT control.id::text AS id,NULL::text AS parent_id,control.revision AS revision,
                    NULL::text AS check_id,NULL::text AS evidence_revision_digest,
                    control.definition->>'title' AS title,NULL::text AS detail,
                    {due_on} AS due_on,NULL::timestamptz AS waiting_since,
                    control.definition->>'ownerMemberId' AS owner_member_id,
                    {owner_active} AS owner_active,
                    {movable} AS can_move_due_date
             FROM ({definitions}) control
             WHERE {owner_filter}
         ) scheduled WHERE scheduled.due_on IS NOT NULL",
        due_on = review_due_on("$1", "control.id", "control.definition"),
        owner_active = active_owner_sql(),
        movable = review_due_date_movable("$1", "control.id", "control.definition"),
        definitions = current_control_definitions(),
    )
}

fn items() -> String {
    query("control.definition->>'ownerMemberId'=$2")
}

fn everyone() -> String {
    query("TRUE")
}

fn no_owner() -> String {
    query(&format!("NOT {}", active_owner_sql()))
}
