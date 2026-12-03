use super::super::{Source, WorkAction, WorkKind};
use crate::{access::Role, control_register::policies::acknowledgements::ASSIGNMENT_SELECT};

/// Published policy revisions assigned to the participant that they have not acknowledged. They
/// have no due date.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::PolicyAcknowledgement,
    action: WorkAction::AcknowledgePolicy,
    roles: &[Role::Participant],
    items,
};

fn items() -> String {
    format!(
        "SELECT assignment.id AS id,NULL::text AS parent_id,assignment.revision AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,
                assignment.title AS title,NULL::text AS detail,NULL::date AS due_on,
                NULL::date AS waiting_since
         FROM ({ASSIGNMENT_SELECT} AND grant_row.recipient_member_id=$2) assignment
         WHERE assignment.acknowledged_at IS NULL"
    )
}
