use super::{
    super::{Source, WorkAction, WorkKind},
    evidence_requests, remediation_tasks,
};
use crate::{
    control_register::{
        CONTROL_OWNERS, current_control_definitions, member_admitted, reviews::review_due_on,
    },
    remediation_tasks::REMEDIATION_OWNERS,
    route_guard::MANAGE_PROGRAM,
};

/// Controls whose owner is no longer a member who may own a control. Every member who manages the
/// program is asked. In team scopes (`everyone` and `no_owner`), controls with a scheduled review
/// date surface in `control_reviews` instead so their urgency and Overview parity are preserved.
pub(super) const CONTROLS: Source = Source {
    kind: WorkKind::ControlOwner,
    action: WorkAction::AssignOwner,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: controls,
    everyone_items: Some(controls_without_review_date),
    no_owner_items: Some(controls_without_review_date),
};

/// Risks whose owner is not a current operator of the workspace. Every member who manages the
/// program is asked.
pub(super) const RISKS: Source = Source {
    kind: WorkKind::RiskOwner,
    action: WorkAction::AssignOwner,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: risks,
    everyone_items: Some(risks),
    no_owner_items: Some(risks),
};

/// Evidence requests waiting for a submission from an assignee who may no longer be asked for
/// evidence. Every member who manages the program, whom the reassign route admits, is asked to
/// reassign them, by the request's due date.
pub(super) const REQUESTS: Source = Source {
    kind: WorkKind::EvidenceRequest,
    action: WorkAction::AssignOwner,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: requests,
    everyone_items: Some(requests),
    no_owner_items: Some(requests),
};

/// Open remediation tasks without an owner who may still own one: the owner left, is no longer an
/// operator, or holds no preset that does assigned work. Every member who manages the program,
/// whom assigning a task admits, is asked, at the check where a task is reassigned, by its due date.
/// The row asks for an owner, so it never reads as the member's own task.
pub(super) const REMEDIATIONS: Source = Source {
    kind: WorkKind::RemediationTask,
    action: WorkAction::AssignOwner,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: remediations,
    everyone_items: Some(remediations),
    no_owner_items: Some(remediations),
};

/// Open nonconformities whose owner may no longer own a corrective action: the owner left, is no
/// longer an operator, or holds no preset that does assigned work. Every member who manages the
/// program is asked to assign a new owner, by the corrective action's due date.
pub(super) const CORRECTIVE_ACTIONS: Source = Source {
    kind: WorkKind::CorrectiveAction,
    action: WorkAction::AssignOwner,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: corrective_actions,
    everyone_items: Some(corrective_actions),
    no_owner_items: Some(corrective_actions),
};

/// SQL: whether `owner` is a current operator of the workspace (`$1`).
fn current_operator(owner: &str) -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members member
                 WHERE member.workspace_id=$1 AND member.member_id={owner} AND member.role='operator')"
    )
}

fn controls_where(extra: &str) -> String {
    format!(
        "SELECT control.id::text AS id,NULL::text AS parent_id,control.revision AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,
                control.definition->>'title' AS title,NULL::text AS detail,
                NULL::date AS due_on,NULL::timestamptz AS waiting_since,
                control.definition->>'ownerMemberId' AS owner_member_id,
                FALSE AS owner_active,FALSE AS can_move_due_date
         FROM ({controls}) control
         WHERE NOT EXISTS (SELECT 1 FROM workspace_members member
                           WHERE member.workspace_id=$1
                             AND member.member_id=control.definition->>'ownerMemberId'
                             AND {may_own}){extra}",
        controls = current_control_definitions(),
        may_own = CONTROL_OWNERS.member_sql("member"),
    )
}

fn controls() -> String {
    controls_where("")
}

fn controls_without_review_date() -> String {
    controls_where(&format!(
        " AND {due_on} IS NULL",
        due_on = review_due_on("$1", "control.id", "control.definition"),
    ))
}

fn risks() -> String {
    format!(
        "SELECT risk.id::text AS id,NULL::text AS parent_id,COALESCE(latest.revision,1) AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,
                COALESCE(latest.title,risk.title) AS title,NULL::text AS detail,
                NULL::date AS due_on,NULL::timestamptz AS waiting_since,
                COALESCE(latest.owner_member_id,risk.owner_member_id) AS owner_member_id,
                FALSE AS owner_active,FALSE AS can_move_due_date
         FROM program_risks risk
         LEFT JOIN LATERAL (
             SELECT revision,title,owner_member_id FROM program_risk_revisions revision
             WHERE (revision.workspace_id,revision.risk_id)=(risk.workspace_id,risk.id)
             ORDER BY revision DESC LIMIT 1
         ) latest ON TRUE
         WHERE risk.workspace_id=$1 AND risk.closed_at IS NULL AND NOT {operator}",
        operator = current_operator("COALESCE(latest.owner_member_id,risk.owner_member_id)"),
    )
}

fn requests() -> String {
    evidence_requests::awaiting("NOT pinned.assignee_active")
}

fn remediations() -> String {
    // A recorded fix waits for its verification, not for an owner. Nonconformity-backed tasks
    // surface via `CORRECTIVE_ACTIONS` so they never duplicate as `remediation_task`.
    remediation_tasks::open(&format!(
        "NOT {} AND task.fixed_at IS NULL AND task.source_kind<>'nonconformity'",
        member_admitted(REMEDIATION_OWNERS)
    ))
}

fn corrective_actions() -> String {
    let may_own = REMEDIATION_OWNERS.member_sql("member");
    format!(
        "SELECT nc.id::text AS id, NULL::text AS parent_id, latest.revision AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                latest.title AS title, NULL::text AS detail,
                latest.due_on AS due_on, NULL::timestamptz AS waiting_since,
                latest.owner_member_id AS owner_member_id,
                FALSE AS owner_active, TRUE AS can_move_due_date
         FROM nonconformities nc
         JOIN LATERAL (
             SELECT revision, title, due_on, status, owner_member_id
             FROM nonconformity_revisions rev
             WHERE (rev.workspace_id, rev.nonconformity_id) = (nc.workspace_id, nc.id)
             ORDER BY rev.revision DESC LIMIT 1
         ) latest ON TRUE
         WHERE nc.workspace_id = $1
           AND latest.status <> 'closed'
           AND NOT EXISTS (
               SELECT 1 FROM workspace_members member
               WHERE member.workspace_id = $1
                 AND member.member_id = latest.owner_member_id
                 AND {may_own}
           )"
    )
}
