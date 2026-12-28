use super::super::{PROVEN_TASK, Source, WorkAction, WorkKind};
use crate::{
    control_register::member_admitted,
    needs_attention::open_remediations_unless,
    remediation_tasks::{
        REMEDIATION_OWNERS,
        store::{another_verifier, fixed_on_time},
    },
    route_guard::{ASSIGNED_WORK, MANAGE_PROGRAM},
};

/// Remediation tasks the member owns that no passing check has verified yet and whose fix they
/// have not recorded, with the due date fixed when the task was recorded (none on GitHub tasks
/// recorded before due dates). A recorded fix is `VERIFICATIONS`, for the members who verify it. A
/// task whose owner may no longer own one is `missing_owners::REMEDIATIONS`, for the members who
/// reassign it.
/// A vendor finding's task names its vendor as parent and detail; a control review's task names its
/// control as parent, with the control's current revision for the link; see [`PARENT`].
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::RemediationTask,
    action: WorkAction::OpenCheck,
    asks: ASSIGNED_WORK,
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: None,
};

/// SQL: the record the open task `task` belongs to, as My work names it: the vendor or control by its ID, a data
/// subject request as `dsr:<id>` and an external finding as `finding:<id>`; null for a check's task.
const PARENT: &str = "COALESCE(task.vendor_id,task.control_id,
     CASE WHEN task.dsr_id IS NOT NULL THEN 'dsr:' || task.dsr_id
          WHEN task.source_kind='external_finding' THEN 'finding:' || task.source_id END)";

fn items() -> String {
    open("task.owner_member_id=$2 AND task.fixed_at IS NULL AND task.source_kind<>'nonconformity'")
}

fn everyone() -> String {
    open(&format!(
        "{} AND task.fixed_at IS NULL AND task.source_kind<>'nonconformity'",
        member_admitted(REMEDIATION_OWNERS)
    ))
}

/// Fixes an assignee recorded that no one has verified yet: the separate step that closes the
/// task, asked of the members whom `POST /api/remediations/{id}/verify` admits, other than the
/// member who recorded the fix while another of them may verify it. A fix recorded by its due
/// date waits from the day it was recorded, so it is not overdue; a later fix keeps its due date.
pub(super) const VERIFICATIONS: Source = Source {
    kind: WorkKind::RemediationTask,
    action: WorkAction::VerifyFix,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: verifications,
    everyone_items: Some(everyone_verifications),
    no_owner_items: None,
};

fn verifications_where(filter: &str) -> String {
    let on_time = fixed_on_time("task.fixed_at", "task.due_on");
    format!(
        "SELECT task.id::text AS id,
                {PARENT} AS parent_id,
                task.control_revision AS revision,
                task.failure_check_id AS check_id,NULL::text AS evidence_revision_digest,
                task.title AS title,
                COALESCE(task.vendor_name,CASE WHEN task.dsr_id IS NOT NULL THEN 'Data subject request' END) AS detail,
                CASE WHEN {on_time} THEN NULL ELSE task.due_on END AS due_on,
                CASE WHEN {on_time} THEN task.fixed_at END AS waiting_since,
                NULL::text AS owner_member_id,NULL::boolean AS owner_active,
                FALSE AS can_move_due_date
         FROM ({open_remediations}) task
         WHERE {filter}",
        open_remediations = open_remediations_unless(PROVEN_TASK, "$10", "$11"),
    )
}

fn verifications() -> String {
    let another = another_verifier("$2");
    verifications_where(&format!(
        "task.fixed_at IS NOT NULL AND (task.fixed_by IS DISTINCT FROM $2 OR NOT {another})"
    ))
}

fn everyone_verifications() -> String {
    verifications_where("task.fixed_at IS NOT NULL")
}

/// Open remediation tasks of the workspace that match `filter`, a predicate on `task`.
pub(super) fn open(filter: &str) -> String {
    format!(
        "SELECT task.id::text AS id,
                {PARENT} AS parent_id,
                task.control_revision AS revision,
                task.failure_check_id AS check_id,NULL::text AS evidence_revision_digest,
                task.title AS title,
                COALESCE(task.vendor_name,CASE WHEN task.dsr_id IS NOT NULL THEN 'Data subject request' END) AS detail,
                task.due_on AS due_on,
                NULL::timestamptz AS waiting_since,
                task.owner_member_id AS owner_member_id,
                ({owned}) AS owner_active,
                FALSE AS can_move_due_date
         FROM ({open_remediations}) task
         WHERE {filter}",
        open_remediations = open_remediations_unless(PROVEN_TASK, "$10", "$11"),
        owned = member_admitted(REMEDIATION_OWNERS),
    )
}
