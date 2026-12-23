use super::{
    super::{Source, WorkAction, WorkKind},
    current_owner,
};
use crate::{control_register::member_admitted, route_guard::MANAGE_PROGRAM};

/// Unfinished actions of an open risk's treatment plan, governed by their due date. The action's owner
/// is asked; one whose owner may no longer change it is every program manager's.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::RiskTreatmentItem,
    action: WorkAction::OpenRiskTreatment,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: Some(no_owner),
};

fn owner_admitted() -> String {
    member_admitted(MANAGE_PROGRAM).replace("owner_member_id", "item.owner_member_id")
}

fn unfinished(filter: &str) -> String {
    format!(
        "SELECT item.id::text AS id,item.risk_id::text AS parent_id,NULL::int AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,item.title AS title,
                risk.title AS detail,item.due_on,NULL::timestamptz AS waiting_since,
                item.owner_member_id AS owner_member_id,{active} AS owner_active,
                FALSE AS can_move_due_date
         FROM program_risk_treatment_items item
         JOIN program_risks register
           ON (register.workspace_id,register.id)=(item.workspace_id,item.risk_id)
         JOIN LATERAL (
             SELECT title FROM program_risk_snapshots snapshot
             WHERE (snapshot.workspace_id,snapshot.risk_id)=(item.workspace_id,item.risk_id)
             ORDER BY revision DESC LIMIT 1
         ) risk ON TRUE
         WHERE item.workspace_id=$1 AND item.status<>'completed' AND item.cancelled_at IS NULL
           AND register.closed_at IS NULL AND {filter}",
        active = current_owner("item.owner_member_id"),
    )
}

fn items() -> String {
    unfinished(&format!(
        "(item.owner_member_id=$2 OR NOT {})",
        owner_admitted()
    ))
}

fn everyone() -> String {
    unfinished("TRUE")
}

fn no_owner() -> String {
    unfinished(&format!("NOT {}", current_owner("item.owner_member_id")))
}
