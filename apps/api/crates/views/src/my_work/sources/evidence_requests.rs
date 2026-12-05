use super::super::{Source, WorkAction, WorkKind};
use crate::control_register::evidence_requests::{
    PINNED_REQUEST_JOINS, REQUEST_AWAITING_SUBMISSION, pinned_request_fields,
};
use crate::{access::Role, route_guard::ASSIGNED_WORK};

/// Evidence requests assigned to the member that wait for their submission (none yet, or the
/// reviewer returned the latest), governed by the due date.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::EvidenceRequest,
    action: WorkAction::UploadEvidence,
    asks: ASSIGNED_WORK.or(&[Role::Participant]),
    grouped: false,
    items,
};

fn items() -> String {
    awaiting("pinned.assignee_member_id=$2")
}

/// Requests of the workspace that wait for their submission and match `filter`, a predicate on
/// `pinned`, each under its control, governed by the due date.
pub(super) fn awaiting(filter: &str) -> String {
    format!(
        "SELECT pinned.id,pinned.control_id AS parent_id,NULL::int AS revision,NULL::text AS check_id,
                NULL::text AS evidence_revision_digest,pinned.control_title AS title,
                pinned.prompt AS detail,pinned.due_on,NULL::date AS waiting_since
         FROM (
             SELECT {fields}
             FROM control_evidence_requests request
             {PINNED_REQUEST_JOINS}
             WHERE request.workspace_id=$1 AND {REQUEST_AWAITING_SUBMISSION}
         ) pinned
         WHERE {filter}",
        fields = pinned_request_fields()
    )
}
