use super::super::{Source, WorkAction, WorkKind};
use crate::route_guard::ANY_MEMBER;

/// Trainings assigned to the signed-in member that are due or overdue: never completed, or a
/// completion that lapsed. Each person completes their own, so there is no team view; program
/// management follows everyone's progress on the People page.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::Training,
    action: WorkAction::CompleteTraining,
    asks: ANY_MEMBER,
    grouped: false,
    items,
    everyone_items: None,
    no_owner_items: None,
};

fn items() -> String {
    "SELECT training.id::text AS id,NULL::text AS parent_id,NULL::integer AS revision,
            NULL::text AS check_id,NULL::text AS evidence_revision_digest,
            training.title AS title,NULL::text AS detail,status.due_on AS due_on,
            NULL::timestamptz AS waiting_since,
            person.member_id AS owner_member_id,
            TRUE AS owner_active,FALSE AS can_move_due_date
     FROM training_person_status status
     JOIN trainings training
       ON (training.workspace_id,training.id)=(status.workspace_id,status.training_id)
     JOIN policy_directory_people person
       ON (person.workspace_id,person.id)=(status.workspace_id,status.person_id)
     WHERE status.workspace_id=$1
       AND person.member_id=$2
       AND status.state IN ('due','overdue')"
        .to_owned()
}
