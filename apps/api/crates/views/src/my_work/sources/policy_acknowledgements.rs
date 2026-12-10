use super::super::{Source, WorkAction, WorkKind};
use crate::{
    access::Role,
    control_register::{
        TODAY_UTC,
        policies::acknowledgements::{ASSIGNMENT_SELECT, IN_FORCE},
    },
    route_guard::Admits,
};

/// Policy revisions in force that are assigned to the participant in an open round (or legacy
/// assignment) and have not been acknowledged or closed.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::PolicyAcknowledgement,
    action: WorkAction::AcknowledgePolicy,
    asks: Admits::external(&[Role::Participant]),
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: None,
};

fn query(grant_filter: &str) -> String {
    format!(
        "SELECT assignment.id AS id,assignment.policy_id AS parent_id,assignment.revision AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,
                assignment.title AS title,NULL::text AS detail,assignment.due_on AS due_on,
                NULL::date AS waiting_since,
                assignment.recipient_member_id AS owner_member_id,
                TRUE AS owner_active,FALSE AS can_move_due_date
         FROM ({ASSIGNMENT_SELECT}
               AND {grant_filter}
               AND (round.id IS NULL OR round.closed_at IS NULL)
               AND publication.effective_from<={TODAY_UTC}
               AND NOT EXISTS (
                   SELECT 1 FROM policy_distribution_recipients recipient
                   WHERE (recipient.workspace_id,recipient.assignment_id)
                         =(assignment.workspace_id,assignment.id)
                     AND recipient.closed_state IS NOT NULL
               )
               AND {IN_FORCE}) assignment
         WHERE assignment.acknowledged_at IS NULL"
    )
}

fn items() -> String {
    query("grant_row.recipient_member_id=$2")
}

fn everyone() -> String {
    query("grant_row.assignment_id IS NOT NULL")
}
