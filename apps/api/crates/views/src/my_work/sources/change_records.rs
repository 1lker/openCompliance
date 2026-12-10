use super::super::{Source, WorkAction, WorkKind};
use crate::{
    access::Role,
    route_guard::{Admits, MANAGE_PROGRAM},
};

const CHANGE_REQUESTERS: Admits = MANAGE_PROGRAM.or(&[Role::Participant]);

/// Implemented emergency changes outside a code host that still await retrospective approval and
/// carry a workspace-configured approval deadline (`emergency_approval_due_at`), for the requester
/// who owns the change record. Mirrors `change_records::store`'s `emergency_approval_status`
/// computation (`statement_timestamp() > emergency_approval_due_at` -> `overdue`), falling back to
/// the queue's date-based `due_soon` / `upcoming` classification while the deadline is ahead.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::ChangeRecord,
    action: WorkAction::OpenChangeRecord,
    asks: CHANGE_REQUESTERS,
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: Some(no_owner),
};

fn active_requester() -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members owner
                 WHERE owner.workspace_id = $1
                   AND owner.member_id = c.requester_member_id
                   AND {})",
        CHANGE_REQUESTERS.member_sql("owner"),
    )
}

fn query(extra: &str) -> String {
    let active = active_requester();
    format!(
        "SELECT c.id::text AS id, NULL::text AS parent_id, NULL::int AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                c.title AS title, NULL::text AS detail,
                (c.emergency_approval_due_at AT TIME ZONE 'UTC')::date AS due_on,
                NULL::date AS waiting_since,
                c.requester_member_id AS owner_member_id,
                ({active}) AS owner_active,
                FALSE AS can_move_due_date,
                CASE
                    WHEN statement_timestamp() > c.emergency_approval_due_at THEN 'overdue'
                    ELSE NULL::text
                END AS state_override
         FROM change_records c
         WHERE c.workspace_id = $1{extra}
           AND c.change_type = 'emergency'
           AND c.implemented_at IS NOT NULL
           AND c.approved_at IS NULL
           AND c.state NOT IN ('rejected', 'closed')
           AND c.emergency_approval_due_at IS NOT NULL"
    )
}

fn items() -> String {
    query("\n           AND c.requester_member_id = $2")
}

fn everyone() -> String {
    query("")
}

fn no_owner() -> String {
    query(&format!("\n           AND NOT ({})", active_requester()))
}
