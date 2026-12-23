use super::{
    super::{Source, WorkAction, WorkKind},
    current_owner,
};
use crate::{
    control_register::member_admitted,
    route_guard::{APPROVE, MANAGE_PROGRAM},
};

/// Approved policies nobody published yet: people keep following the earlier text, or none. A
/// revision that still waits for a signature is left out, because it cannot be published.
pub(super) const PUBLICATIONS: Source = Source {
    kind: WorkKind::PolicyPublication,
    action: WorkAction::PublishPolicy,
    asks: APPROVE,
    grouped: false,
    items: publications,
    everyone_items: Some(publications),
    no_owner_items: None,
};

/// Policies a review sent back for changes. The policy's owner is asked; a policy without an owner who
/// manages the program is every program manager's.
pub(super) const CHANGES: Source = Source {
    kind: WorkKind::PolicyChanges,
    action: WorkAction::RevisePolicy,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: changes,
    everyone_items: Some(everyone_changes),
    no_owner_items: Some(no_owner_changes),
};

/// SQL query of the policies this module lists, by ID. The setup source leaves these out, so that one
/// policy is not asked for twice.
pub(super) fn listed_policy_ids() -> String {
    format!(
        "SELECT step.id FROM ({} UNION ALL {}) step",
        publications(),
        everyone_changes()
    )
}

fn owner_admitted() -> String {
    member_admitted(MANAGE_PROGRAM).replace("owner_member_id", "policy.owner_member_id")
}

/// The latest revision of each policy in use, by the decision its review recorded.
fn reviewed(decision: &str, owner: &str, active: &str, filter: &str) -> String {
    format!(
        "SELECT policy.id::text AS id,NULL::text AS parent_id,head.revision AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,head.title AS title,
                NULL::text AS detail,NULL::date AS due_on,
                (review.reviewed_at AT TIME ZONE 'UTC')::date AS waiting_since,
                {owner} AS owner_member_id,{active} AS owner_active,
                FALSE AS can_move_due_date
         FROM program_policies policy
         JOIN LATERAL (
             SELECT revision,title FROM program_policy_revisions
             WHERE (workspace_id,policy_id)=(policy.workspace_id,policy.id)
             ORDER BY revision DESC LIMIT 1
         ) head ON TRUE
         JOIN program_policy_reviews review
           ON (review.workspace_id,review.policy_id,review.revision)
              =(policy.workspace_id,policy.id,head.revision)
         WHERE policy.workspace_id=$1 AND policy.retired_at IS NULL
           AND review.decision='{decision}' AND {filter}"
    )
}

fn publications() -> String {
    reviewed(
        "approved",
        "NULL::text",
        "NULL::boolean",
        "NOT EXISTS (
             SELECT FROM program_policy_publications publication
             WHERE (publication.workspace_id,publication.policy_id,publication.revision)
                   =(policy.workspace_id,policy.id,head.revision)
         ) AND NOT EXISTS (
             SELECT FROM document_signature_requests request
             WHERE request.workspace_id=policy.workspace_id AND request.document_kind='policy'
               AND request.document_id=policy.id::text AND request.revision=head.revision
               AND NOT EXISTS (
                   SELECT FROM document_signatures signature
                   WHERE (signature.workspace_id,signature.request_id)
                         =(request.workspace_id,request.id))
         )",
    )
}

fn sent_back(filter: &str) -> String {
    reviewed(
        "changes_requested",
        "policy.owner_member_id",
        &current_owner("policy.owner_member_id"),
        filter,
    )
}

fn changes() -> String {
    sent_back(&format!(
        "(policy.owner_member_id=$2 OR NOT {})",
        owner_admitted()
    ))
}

fn everyone_changes() -> String {
    sent_back("TRUE")
}

fn no_owner_changes() -> String {
    sent_back(&format!("NOT {}", current_owner("policy.owner_member_id")))
}
