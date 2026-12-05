use super::super::{Source, WorkAction, WorkKind};
use crate::{
    control_register::{CONTROL_OWNERS, current_control_definitions},
    route_guard::MANAGE_PROGRAM,
};

/// Controls whose owner is no longer a member who may own a control. Every member who manages the
/// program is asked.
pub(super) const CONTROLS: Source = Source {
    kind: WorkKind::ControlOwner,
    action: WorkAction::AssignOwner,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: controls,
};

/// Risks whose owner is not a current operator of the workspace. Every operator is asked.
pub(super) const RISKS: Source = Source {
    kind: WorkKind::RiskOwner,
    action: WorkAction::AssignOwner,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: risks,
};

/// SQL: whether `owner` is a current operator of the workspace (`$1`).
fn current_operator(owner: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members member
                 WHERE member.workspace_id=$1 AND member.member_id={owner} AND member.role='operator')"
    )
}

fn controls() -> String {
    format!(
        "SELECT control.id::text AS id,NULL::text AS parent_id,control.revision AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,
                control.definition->>'title' AS title,NULL::text AS detail,
                NULL::date AS due_on,NULL::date AS waiting_since
         FROM ({controls}) control
         WHERE NOT EXISTS (SELECT 1 FROM workspace_members member
                           WHERE member.workspace_id=$1
                             AND member.member_id=control.definition->>'ownerMemberId'
                             AND {may_own})",
        controls = current_control_definitions(),
        may_own = CONTROL_OWNERS.member_sql("member"),
    )
}

fn risks() -> String {
    format!(
        "SELECT risk.id::text AS id,NULL::text AS parent_id,COALESCE(latest.revision,1) AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,
                COALESCE(latest.title,risk.title) AS title,NULL::text AS detail,
                NULL::date AS due_on,NULL::date AS waiting_since
         FROM program_risks risk
         LEFT JOIN LATERAL (
             SELECT revision,title,owner_member_id FROM program_risk_revisions revision
             WHERE (revision.workspace_id,revision.risk_id)=(risk.workspace_id,risk.id)
             ORDER BY revision DESC LIMIT 1
         ) latest ON TRUE
         WHERE risk.workspace_id=$1 AND NOT {operator}",
        operator = current_operator("COALESCE(latest.owner_member_id,risk.owner_member_id)"),
    )
}
