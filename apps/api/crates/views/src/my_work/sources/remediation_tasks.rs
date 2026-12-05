use super::super::{Source, WorkAction, WorkKind};
use crate::{access::Role, control_register::OPERATOR_MEMBER, needs_attention::open_remediations};

/// Remediation tasks the member owns that no passing check has verified yet, with the due date
/// fixed when the task was recorded (none on GitHub tasks recorded before due dates). A task whose
/// owner is no longer an operator of the workspace is every operator's, so someone can reassign it.
/// A vendor finding's task names its vendor as parent and detail; a control review's task names its
/// control as parent, with the control's current revision for the link.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::RemediationTask,
    action: WorkAction::OpenCheck,
    roles: &[Role::Operator],
    grouped: false,
    items,
};

fn items() -> String {
    format!(
        "SELECT task.id::text AS id,COALESCE(task.vendor_id,task.control_id) AS parent_id,
                task.control_revision AS revision,
                task.failure_check_id AS check_id,NULL::text AS evidence_revision_digest,
                task.title AS title,task.vendor_name AS detail,task.due_on AS due_on,
                NULL::date AS waiting_since
         FROM ({open_remediations}) task
         WHERE task.owner_member_id=$2 OR NOT {OPERATOR_MEMBER}",
        open_remediations = open_remediations(),
    )
}
