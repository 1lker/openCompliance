use super::super::{Source, WorkAction, WorkKind};
use crate::{access::Role, route_guard::MANAGE_PROGRAM};

/// Implemented emergency changes outside a code host that still await retrospective approval and
/// carry a workspace-configured approval deadline (`emergency_approval_due_at`), for the requester
/// who owns the change record. Mirrors `change_records::store`'s `emergency_approval_status`
/// computation (`statement_timestamp() > emergency_approval_due_at` -> `overdue`), falling back to
/// the queue's date-based `due_soon` / `upcoming` classification while the deadline is ahead.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::ChangeRecord,
    action: WorkAction::OpenChangeRecord,
    asks: MANAGE_PROGRAM.or(&[Role::Participant]),
    grouped: false,
    items,
};

fn items() -> String {
    "SELECT c.id::text AS id, NULL::text AS parent_id, NULL::int AS revision,
            NULL::text AS check_id, NULL::text AS evidence_revision_digest,
            c.title AS title, NULL::text AS detail,
            (c.emergency_approval_due_at AT TIME ZONE 'UTC')::date AS due_on,
            NULL::date AS waiting_since,
            CASE
                WHEN statement_timestamp() > c.emergency_approval_due_at THEN 'overdue'
                ELSE NULL::text
            END AS state_override
     FROM change_records c
     WHERE c.workspace_id = $1
       AND c.requester_member_id = $2
       AND c.change_type = 'emergency'
       AND c.implemented_at IS NOT NULL
       AND c.approved_at IS NULL
       AND c.state NOT IN ('rejected', 'closed')
       AND c.emergency_approval_due_at IS NOT NULL"
        .to_owned()
}
