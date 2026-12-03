use super::super::{Source, WorkAction, WorkKind};
use crate::{access::Role, control_register::needs_attention::OPEN_REMEDIATIONS};

/// Remediation tasks the member owns that no passing check has verified yet. They have no due date.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::RemediationTask,
    action: WorkAction::OpenCheck,
    roles: &[Role::Operator],
    items,
};

fn items() -> String {
    format!(
        "SELECT task.id::text AS id,NULL::text AS parent_id,NULL::int AS revision,
                task.failure_check_id AS check_id,NULL::text AS evidence_revision_digest,
                task.title AS title,NULL::text AS detail,NULL::date AS due_on,
                NULL::date AS waiting_since
         FROM ({OPEN_REMEDIATIONS}) task
         WHERE task.owner_member_id=$2"
    )
}
