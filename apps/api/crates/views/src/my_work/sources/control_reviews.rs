use super::super::{Source, WorkAction, WorkKind};
use crate::{control_register::current_control_definitions, route_guard::OWN_CONTROLS};

/// Controls the member owns, governed by the control's next review date.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::ControlReview,
    action: WorkAction::ReviewControl,
    asks: OWN_CONTROLS,
    grouped: true,
    items,
};

fn items() -> String {
    format!(
        "SELECT control.id::text AS id,NULL::text AS parent_id,control.revision AS revision,
                NULL::text AS check_id,NULL::text AS evidence_revision_digest,
                control.definition->>'title' AS title,NULL::text AS detail,
                (control.definition->>'nextReviewOn')::date AS due_on,NULL::date AS waiting_since
         FROM ({}) control
         WHERE control.definition->>'ownerMemberId'=$2",
        current_control_definitions()
    )
}
