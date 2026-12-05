use super::super::{Source, WorkAction, WorkKind};
use crate::{access::Role, control_register::OPERATOR_MEMBER, needs_attention::OPEN_REMEDIATIONS};

/// Remediation tasks the member owns that no passing check has verified yet, with the due date
/// fixed when the task was recorded (none on GitHub tasks recorded before due dates). A task whose
/// owner is no longer an operator of the workspace is every operator's, so someone can reassign it.
/// A vendor finding's task names its vendor as parent and detail.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::RemediationTask,
    action: WorkAction::OpenCheck,
    roles: &[Role::Operator],
    grouped: false,
    items,
};

fn items() -> String {
    format!(
        "SELECT task.id::text AS id,task.vendor_id AS parent_id,NULL::int AS revision,
                task.failure_check_id AS check_id,NULL::text AS evidence_revision_digest,
                task.title AS title,task.vendor_name AS detail,task.due_on AS due_on,
                NULL::date AS waiting_since
         FROM ({OPEN_REMEDIATIONS}) task
         WHERE task.owner_member_id=$2 OR NOT {OPERATOR_MEMBER}"
    )
}
