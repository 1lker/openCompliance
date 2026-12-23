use super::super::{Source, WorkAction, WorkKind};
use crate::{
    control_register::member_admitted,
    route_guard::{ASSIGNED_WORK, MANAGE_PROGRAM},
};

/// Free-form tasks the member owns that are not completed or closed as not relevant, by due date.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::AdHocTask,
    action: WorkAction::CompleteTask,
    asks: ASSIGNED_WORK,
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: None,
};

/// Open free-form tasks whose owner may no longer hold assigned work. Every member who manages the
/// program, whom editing a task admits, is asked to give it a new owner, by its due date.
pub(super) const MISSING_OWNERS: Source = Source {
    kind: WorkKind::AdHocTask,
    action: WorkAction::AssignOwner,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: missing_owners,
    everyone_items: Some(missing_owners),
    no_owner_items: Some(missing_owners),
};

fn open(filter: &str) -> String {
    format!(
        "SELECT task.id::text AS id,NULL::text AS parent_id,NULL::int AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,
                task.title AS title,NULL::text AS detail,
                task.due_on AS due_on,NULL::timestamptz AS waiting_since,
                task.owner_member_id AS owner_member_id,
                ({owned}) AS owner_active,
                FALSE AS can_move_due_date
         FROM ad_hoc_tasks task
         WHERE task.workspace_id=$1 AND task.outcome IS NULL AND {filter}",
        owned = member_admitted(ASSIGNED_WORK).replace("owner_member_id", "task.owner_member_id"),
    )
}

fn items() -> String {
    open("task.owner_member_id=$2")
}

fn everyone() -> String {
    let owned = member_admitted(ASSIGNED_WORK).replace("owner_member_id", "task.owner_member_id");
    open(&owned)
}

fn missing_owners() -> String {
    let owned = member_admitted(ASSIGNED_WORK).replace("owner_member_id", "task.owner_member_id");
    open(&format!("NOT {owned}"))
}
