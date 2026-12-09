use super::super::{Source, WorkAction, WorkKind};
use crate::{
    control_register::member_admitted, needs_attention::expired_exceptions,
    route_guard::MANAGE_PROGRAM,
};

/// Approved exceptions the member owns that have expired while their check has not passed and
/// no retest verified it: the same exceptions Overview lists. Every member who manages the program
/// is asked, because a new exception or a remediation task follows one up. An exception whose owner
/// no longer manages the program (they left, are no longer an operator, or hold no preset that
/// grants it) is every such member's. The date is the day the exception expired, so the work is
/// overdue from the next day.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::ExpiredException,
    action: WorkAction::OpenCheck,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: Some(no_owner),
};

fn query(filter: Option<&str>) -> String {
    let follows_up = member_admitted(MANAGE_PROGRAM);
    let where_clause = filter.map_or_else(String::new, |clause| format!(" WHERE {clause}"));
    format!(
        "SELECT expired.id::text AS id,NULL::text AS parent_id,NULL::int AS revision,
                expired.check_id AS check_id,expired.evidence_revision_digest AS evidence_revision_digest,
                COALESCE(expired.title,expired.check_id) AS title,NULL::text AS detail,
                (expired.expires_at AT TIME ZONE 'UTC')::date AS due_on,NULL::date AS waiting_since,
                expired.owner_member_id AS owner_member_id,
                ({follows_up}) AS owner_active,FALSE AS can_move_due_date
         FROM ({expired}) expired{where_clause}",
        expired = expired_exceptions("$10", "$11"),
    )
}

fn items() -> String {
    let follows_up = member_admitted(MANAGE_PROGRAM);
    query(Some(&format!(
        "expired.owner_member_id=$2 OR NOT {follows_up}"
    )))
}

fn everyone() -> String {
    query(None)
}

fn no_owner() -> String {
    let follows_up = member_admitted(MANAGE_PROGRAM);
    query(Some(&format!("NOT {follows_up}")))
}
