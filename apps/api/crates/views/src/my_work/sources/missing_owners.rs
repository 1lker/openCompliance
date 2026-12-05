use super::{
    super::{Source, WorkAction, WorkKind},
    evidence_requests,
};
use crate::{access::Role, control_register::current_control_definitions};

/// Controls whose owner is not a current operator of the workspace. Every operator is asked.
pub(super) const CONTROLS: Source = Source {
    kind: WorkKind::ControlOwner,
    action: WorkAction::AssignOwner,
    roles: &[Role::Operator],
    grouped: false,
    items: controls,
};

/// Risks whose owner is not a current operator of the workspace. Every operator is asked.
pub(super) const RISKS: Source = Source {
    kind: WorkKind::RiskOwner,
    action: WorkAction::AssignOwner,
    roles: &[Role::Operator],
    grouped: false,
    items: risks,
};

/// Evidence requests waiting for a submission from an assignee who may no longer be asked for
/// evidence. Every operator is asked to reassign them, by the request's due date.
pub(super) const REQUESTS: Source = Source {
    kind: WorkKind::EvidenceRequest,
    action: WorkAction::AssignOwner,
    roles: &[Role::Operator],
    grouped: false,
    items: requests,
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
         WHERE NOT {operator}",
        controls = current_control_definitions(),
        operator = current_operator("control.definition->>'ownerMemberId'"),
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

fn requests() -> String {
    evidence_requests::awaiting("NOT pinned.assignee_active")
}
