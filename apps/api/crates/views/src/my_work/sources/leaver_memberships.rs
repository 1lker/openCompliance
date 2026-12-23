use super::super::{Source, WorkAction, WorkKind};
use crate::{people_register::departures::open_membership_sql, route_guard::ADMINISTER};

/// People who left while their app membership stayed open: whoever recorded it may not manage
/// members, a directory reported it, or the account is one that is never closed by itself. A
/// membership somebody chose to keep open is not asked about. The members who manage members are
/// asked, by the leaver's member ID.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::LeaverMembership,
    action: WorkAction::CloseMembership,
    asks: ADMINISTER,
    grouped: false,
    items,
    everyone_items: Some(items),
    no_owner_items: None,
};

fn items() -> String {
    format!(
        "SELECT membership.member_id AS id,NULL::text AS parent_id,NULL::integer AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,
                person.display_name AS title,NULL::text AS detail,
                departure.left_on AS due_on,NULL::timestamptz AS waiting_since,
                NULL::text AS owner_member_id,NULL::boolean AS owner_active,
                FALSE AS can_move_due_date
         FROM policy_directory_person_departures departure
         JOIN policy_directory_people person
           ON (person.workspace_id,person.id)=(departure.workspace_id,departure.person_id)
         CROSS JOIN LATERAL (SELECT {} AS member_id) membership
         WHERE departure.workspace_id=$1 AND departure.rejoined_at IS NULL
           AND departure.membership_kept_by_member_id IS NULL
           AND membership.member_id IS NOT NULL",
        open_membership_sql("person"),
    )
}
