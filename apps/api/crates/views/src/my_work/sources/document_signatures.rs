use super::super::{Source, WorkAction, WorkKind};
use crate::route_guard::ANY_MEMBER;

/// Policy revisions that name the signed-in member as a signatory and wait for their signature.
pub(super) const POLICIES: Source = Source {
    kind: WorkKind::DocumentSignature,
    action: WorkAction::SignDocument,
    asks: ANY_MEMBER,
    grouped: false,
    items: policies,
    everyone_items: None,
    no_owner_items: None,
};

/// Documents sent to the signed-in member for signature that nobody refused or cancelled.
pub(super) const REQUESTS: Source = Source {
    kind: WorkKind::DocumentSignature,
    action: WorkAction::SignDocument,
    asks: ANY_MEMBER,
    grouped: false,
    items: requests,
    everyone_items: None,
    no_owner_items: None,
};

fn policies() -> String {
    "SELECT 'policy:' || request.id AS id,request.document_id AS parent_id,request.revision AS revision,
            NULL::text AS check_id,NULL::text AS evidence_revision_digest,request.title AS title,
            NULL::text AS detail,NULL::date AS due_on,
            (request.requested_at AT TIME ZONE 'UTC')::date AS waiting_since,
            request.member_id AS owner_member_id,TRUE AS owner_active,FALSE AS can_move_due_date
     FROM document_signature_requests request
     JOIN program_policies policy
       ON policy.workspace_id=request.workspace_id AND policy.id::text=request.document_id
     WHERE request.workspace_id=$1 AND request.member_id=$2 AND request.document_kind='policy'
       AND policy.retired_at IS NULL
       AND NOT EXISTS (
           SELECT FROM program_policy_revisions later
           WHERE (later.workspace_id,later.policy_id)=(policy.workspace_id,policy.id)
             AND later.revision>request.revision)
       AND NOT EXISTS (
           SELECT FROM document_signatures signature
           WHERE (signature.workspace_id,signature.request_id)=(request.workspace_id,request.id))"
        .to_owned()
}

fn requests() -> String {
    "SELECT 'request:' || request.id AS id,NULL::text AS parent_id,request.revision AS revision,
            NULL::text AS check_id,NULL::text AS evidence_revision_digest,request.title AS title,
            NULL::text AS detail,NULL::date AS due_on,
            (request.requested_at AT TIME ZONE 'UTC')::date AS waiting_since,
            signer.member_id AS owner_member_id,TRUE AS owner_active,FALSE AS can_move_due_date
     FROM signing_requests request
     JOIN signing_recipients signer
       ON (signer.workspace_id,signer.request_id)=(request.workspace_id,request.id)
     WHERE request.workspace_id=$1 AND signer.member_id=$2
       AND NOT EXISTS (
           SELECT FROM signing_outcomes outcome
           WHERE (outcome.workspace_id,outcome.request_id)=(request.workspace_id,request.id))
       AND NOT EXISTS (
           SELECT FROM signing_confirmations confirmation
           WHERE (confirmation.workspace_id,confirmation.request_id,confirmation.member_id)
                 =(request.workspace_id,request.id,signer.member_id))"
        .to_owned()
}
