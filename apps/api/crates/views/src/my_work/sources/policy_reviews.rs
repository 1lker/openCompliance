use super::{
    super::{Source, WorkAction, WorkKind},
    current_owner,
};
use crate::{control_register::member_admitted, route_guard::MANAGE_PROGRAM};

/// Policies in force, governed by the day their periodic review is due. The policy's owner is asked; a
/// policy without an owner who manages the program is every program manager's.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::PolicyReview,
    action: WorkAction::RecordPolicyReview,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: Some(no_owner),
};

fn owner_admitted() -> String {
    member_admitted(MANAGE_PROGRAM).replace("owner_member_id", "policy.owner_member_id")
}

fn scheduled(filter: &str) -> String {
    format!(
        "SELECT policy.id::text AS id,NULL::text AS parent_id,schedule.in_force_revision AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,in_force.title AS title,
                NULL::text AS detail,schedule.next_review_on AS due_on,NULL::timestamptz AS waiting_since,
                policy.owner_member_id AS owner_member_id,{active} AS owner_active,
                FALSE AS can_move_due_date
         FROM program_policies policy
         JOIN program_policy_review_schedule schedule
           ON (schedule.workspace_id,schedule.policy_id)=(policy.workspace_id,policy.id)
         JOIN program_policy_revisions in_force
           ON (in_force.workspace_id,in_force.policy_id,in_force.revision)
              =(policy.workspace_id,policy.id,schedule.in_force_revision)
         WHERE policy.workspace_id=$1 AND policy.retired_at IS NULL
           AND schedule.next_review_on IS NOT NULL AND {filter}",
        active = current_owner("policy.owner_member_id"),
    )
}

fn items() -> String {
    scheduled(&format!(
        "(policy.owner_member_id=$2 OR NOT {})",
        owner_admitted()
    ))
}

fn everyone() -> String {
    scheduled("TRUE")
}

fn no_owner() -> String {
    scheduled(&format!("NOT {}", current_owner("policy.owner_member_id")))
}
