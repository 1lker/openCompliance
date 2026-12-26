use open_compliance_controls::{
    change_records::{ChangeWork, IMPLEMENTATION_DUE_SQL, unrecorded_sql},
    independence,
};

use super::{
    super::{Source, WorkAction, WorkKind},
    program_member,
};
use crate::{
    access::Role,
    route_guard::{APPROVE, Admits, MANAGE_PROGRAM},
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
                NULL::timestamptz AS waiting_since,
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

/// Approved changes nobody has recorded as carried out, asked of the requester when they may record it
/// and otherwise of every member who may. The planned day is the deadline; without one the change
/// waits since its approval. A workspace that never recorded this can hold hundreds, so they are one
/// row in every list and in the digest. The register lists the ones a row counts by the same rule.
pub(super) const IMPLEMENTATIONS: Source = Source {
    kind: WorkKind::ChangeRecord,
    action: WorkAction::ImplementChange,
    asks: MANAGE_PROGRAM,
    grouped: true,
    items: || implementations(ChangeWork::Mine),
    everyone_items: Some(|| implementations(ChangeWork::Everyone)),
    no_owner_items: Some(|| implementations(ChangeWork::NoOwner)),
};

fn implementations(work: ChangeWork) -> String {
    format!(
        "SELECT c.id::text AS id, NULL::text AS parent_id, NULL::int AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                c.title AS title, NULL::text AS detail,
                {IMPLEMENTATION_DUE_SQL} AS due_on,
                CASE WHEN c.planned_at IS NULL
                     THEN COALESCE(c.approved_at, c.submitted_at, c.created_at) END AS waiting_since,
                c.requester_member_id AS owner_member_id,
                ({active}) AS owner_active,
                FALSE AS can_move_due_date, NULL::text AS state_override
         FROM change_records c
         WHERE c.workspace_id = $1 AND {unrecorded}",
        unrecorded = unrecorded_sql(work, "$2"),
        active = program_member("c.requester_member_id"),
    )
}

/// Changes that wait for an approval: submitted ones, and emergencies that were implemented before
/// anyone approved them. Every approver who did not request the change is asked. An emergency keeps
/// the deadline of its retrospective approval; any other is dated by the day it was submitted.
pub(super) const APPROVALS: Source = Source {
    kind: WorkKind::ChangeApproval,
    action: WorkAction::ApproveChange,
    asks: APPROVE,
    grouped: false,
    items: approvals,
    everyone_items: Some(everyone_approvals),
    no_owner_items: None,
};

fn approvals_where(filter: &str) -> String {
    format!(
        "SELECT c.id::text AS id, NULL::text AS parent_id, NULL::int AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                c.title AS title, NULL::text AS detail,
                (c.emergency_approval_due_at AT TIME ZONE 'UTC')::date AS due_on,
                CASE WHEN c.emergency_approval_due_at IS NULL
                     THEN COALESCE(c.implemented_at, c.submitted_at, c.created_at) END AS waiting_since,
                NULL::text AS owner_member_id, NULL::boolean AS owner_active,
                FALSE AS can_move_due_date,
                CASE WHEN statement_timestamp() > c.emergency_approval_due_at THEN 'overdue'
                     ELSE NULL::text END AS state_override
         FROM change_records c
         WHERE c.workspace_id = $1 AND c.approved_at IS NULL
           AND (c.state = 'awaiting_approval'
                OR (c.change_type = 'emergency' AND c.state = 'implemented'))
           AND {filter}"
    )
}

fn approvals() -> String {
    approvals_where(&independence::predicate(
        "c.workspace_id",
        "c.requester_member_id",
        "$2",
    ))
}

/// An implemented emergency with a deadline is already in this scope as its requester's work.
fn everyone_approvals() -> String {
    approvals_where("(c.state = 'awaiting_approval' OR c.emergency_approval_due_at IS NULL)")
}
