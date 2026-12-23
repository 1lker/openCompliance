use super::super::{Source, WorkAction, WorkKind};
use crate::route_guard::MANAGE_PROGRAM;

/// Leavers with an access removal or an offboarding task past its deadline, one row per leaver
/// by the earliest deadline missed, naming the overdue item when there is one and counting them otherwise. Every member who manages the
/// program is asked, as on the Leavers tab. The rows come from `offboarding_overdue_items`, which
/// the offboarding sweep and every confirmation keep in step with the leavers' records.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::OffboardingOverdue,
    action: WorkAction::OpenOffboarding,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items,
    everyone_items: Some(items),
    no_owner_items: None,
};

fn items() -> String {
    "SELECT item.departure_id::text AS id,NULL::text AS parent_id,NULL::integer AS revision,
            NULL::text AS check_id,NULL::text AS evidence_revision_digest,
            person.display_name AS title,
            CASE WHEN count(*) = 1 THEN left(min(item.item_name), 80)
                 ELSE count(*)::text || ' overdue' END AS detail,
            min(item.deadline_on) AS due_on,NULL::timestamptz AS waiting_since,
            NULL::text AS owner_member_id,NULL::boolean AS owner_active,
            FALSE AS can_move_due_date
     FROM offboarding_overdue_items item
     JOIN policy_directory_person_departures departure
       ON (departure.workspace_id,departure.id)=(item.workspace_id,item.departure_id)
     JOIN policy_directory_people person
       ON (person.workspace_id,person.id)=(departure.workspace_id,departure.person_id)
     WHERE item.workspace_id=$1 AND departure.undone_at IS NULL
     GROUP BY item.departure_id,person.display_name"
        .to_owned()
}
