use super::super::{Source, WorkAction, WorkKind};
use crate::{
    control_register::{current_control_definitions, reviews::review_due_on},
    route_guard::OWN_CONTROLS,
};

/// Controls the member owns, governed by the day their next review is due.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::ControlReview,
    action: WorkAction::ReviewControl,
    asks: OWN_CONTROLS,
    grouped: true,
    items,
};

fn items() -> String {
    // A control whose latest review left its next review date empty has no review to do.
    format!(
        "SELECT * FROM (
             SELECT control.id::text AS id,NULL::text AS parent_id,control.revision AS revision,
                    NULL::text AS check_id,NULL::text AS evidence_revision_digest,
                    control.definition->>'title' AS title,NULL::text AS detail,
                    {due_on} AS due_on,NULL::date AS waiting_since
             FROM ({definitions}) control
             WHERE control.definition->>'ownerMemberId'=$2
         ) scheduled WHERE scheduled.due_on IS NOT NULL",
        due_on = review_due_on("$1", "control.id", "control.definition"),
        definitions = current_control_definitions(),
    )
}
