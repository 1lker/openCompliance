use super::super::{Source, WorkAction, WorkKind};
use crate::route_guard::MANAGE_PROGRAM;

/// New hires with an open step the member owns, or an overdue one nobody may own any more or was
/// ever asked for, which everyone who manages the program sees. One row per person by the
/// earliest due date, naming the step when there is one and counting them otherwise. The rows
/// come from `new_hire_open_steps`, which the new hire sweep and every confirmation keep in step
/// with the checklists. A policy or training asked of the person is their own work, not listed.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::NewHireStep,
    action: WorkAction::OpenNewHire,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: None,
};

fn items() -> String {
    open(
        "(step.owner_member_id=$2 OR (step.owner_member_id IS NULL
           AND step.deadline_on < (statement_timestamp() AT TIME ZONE 'UTC')::date))",
    )
}

fn everyone() -> String {
    open("TRUE")
}

fn open(filter: &str) -> String {
    // The row names an owner when every step in it has the same one, who may still own it.
    let single =
        "count(DISTINCT step.owner_member_id) = 1 AND count(step.owner_member_id) = count(*)";
    format!(
        "SELECT step.new_hire_id::text AS id,NULL::text AS parent_id,NULL::integer AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,
                person.display_name AS title,
                CASE WHEN count(*) = 1 THEN left(min(step.step_name), 80)
                     ELSE count(*)::text || ' steps' END AS detail,
                min(step.deadline_on) AS due_on,NULL::timestamptz AS waiting_since,
                CASE WHEN {single} THEN min(step.owner_member_id) END AS owner_member_id,
                CASE WHEN {single} THEN TRUE END AS owner_active,
                FALSE AS can_move_due_date
         FROM new_hire_open_steps step
         JOIN new_hires hire ON (hire.workspace_id,hire.id)=(step.workspace_id,step.new_hire_id)
         JOIN policy_directory_people person
           ON (person.workspace_id,person.id)=(hire.workspace_id,hire.person_id)
         WHERE step.workspace_id=$1 AND hire.dismissed_at IS NULL AND {filter}
         GROUP BY step.new_hire_id,person.display_name"
    )
}
