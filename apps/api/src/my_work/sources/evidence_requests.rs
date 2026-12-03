use super::super::{Source, WorkAction, WorkKind};
use crate::{
    access::Role,
    control_register::evidence_requests::{
        PINNED_REQUEST_FIELDS, PINNED_REQUEST_JOINS, REQUEST_UNSUBMITTED,
    },
};

/// Evidence requests assigned to the member that have no submission yet, governed by the due date.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::EvidenceRequest,
    action: WorkAction::UploadEvidence,
    roles: &[Role::Operator],
    items,
};

fn items() -> String {
    format!(
        "SELECT pinned.id,pinned.control_id AS parent_id,NULL::int AS revision,NULL::text AS check_id,
                NULL::text AS evidence_revision_digest,pinned.control_title AS title,
                pinned.prompt AS detail,pinned.due_on,NULL::date AS waiting_since
         FROM (
             SELECT {PINNED_REQUEST_FIELDS}
             FROM control_evidence_requests request
             {PINNED_REQUEST_JOINS}
             WHERE request.workspace_id=$1 AND request.assignee_member_id=$2 AND {REQUEST_UNSUBMITTED}
         ) pinned"
    )
}
