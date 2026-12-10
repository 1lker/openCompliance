use open_compliance_audit::incidents::constants::GDPR_AUTHORITY_DEADLINE_HOURS;

use super::super::{Source, WorkAction, WorkKind};
use crate::route_guard::MANAGE_PROGRAM;

/// Real personal data breaches (`is_exercise = false`, kind `personal_data_breach` or `both`)
/// owned by the member whose GDPR Art. 33(1) 72-hour supervisory authority notification clock is
/// still running (`aware_at` recorded, authority not yet notified, and notification not decided
/// `not_required`). Mirrors `incidents::clock::compute_clock_state` and
/// `incidents::store::compute_summary`: past the 72-hour UTC timestamp is `overdue`; when the
/// workspace configures `incident_workspace_settings.breach_due_soon_hours` (1..=71), that exact
/// hour window decides `due_soon` vs `upcoming`; when `breach_due_soon_hours` is unset (`NULL`),
/// `state_override` is `'upcoming'` (matching `Pending` in the Incidents register, so pre-deadline
/// breaches stay out of `due_soon` and the daily digest until `breach_due_soon_hours` is
/// configured or the 72-hour deadline passes). Carries only the incident reference and title —
/// never breach narratives, affected categories, or contact details.
pub(super) const BREACHES: Source = Source {
    kind: WorkKind::SecurityIncident,
    action: WorkAction::OpenIncident,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: breaches,
};

/// Open closing follow-up items (`incident_follow_ups.status = 'open'`) assigned to the member.
/// Dated items follow the register's UTC date rule (`due_on < TODAY_UTC` -> overdue) and the
/// queue's due-soon window (`$4`); undated items appear under `no_date`. Carries only the parent
/// incident reference, follow-up title, and parent incident title.
pub(super) const FOLLOW_UPS: Source = Source {
    kind: WorkKind::IncidentFollowUp,
    action: WorkAction::OpenIncidentFollowUp,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: follow_ups,
};

fn breaches() -> String {
    let deadline_hours = GDPR_AUTHORITY_DEADLINE_HOURS;
    let max_due_soon_hours = deadline_hours - 1;
    format!(
        "SELECT i.id::text AS id, NULL::text AS parent_id, NULL::int AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                i.reference || ' · ' || i.title AS title, NULL::text AS detail,
                ((b.aware_at + interval '{deadline_hours} hours') AT TIME ZONE 'UTC')::date AS due_on,
                NULL::date AS waiting_since,
                CASE
                    WHEN statement_timestamp() > b.aware_at + interval '{deadline_hours} hours'
                        THEN 'overdue'
                    WHEN s.breach_due_soon_hours BETWEEN 1 AND {max_due_soon_hours}
                         AND statement_timestamp()
                             >= (b.aware_at + interval '{deadline_hours} hours')
                                - make_interval(hours => s.breach_due_soon_hours)
                        THEN 'due_soon'
                    ELSE 'upcoming'
                END AS state_override
         FROM incidents i
         JOIN incident_breach_assessments b
           ON (b.workspace_id, b.incident_id) = (i.workspace_id, i.id)
         LEFT JOIN incident_workspace_settings s
           ON s.workspace_id = i.workspace_id
         WHERE i.workspace_id = $1
           AND NOT i.is_exercise
           AND i.kind IN ('personal_data_breach', 'both')
           AND i.owner_member_id = $2
           AND b.aware_at IS NOT NULL
           AND b.authority_notified_at IS NULL
           AND b.authority_notification_decision <> 'not_required'"
    )
}

fn follow_ups() -> String {
    "SELECT f.id::text AS id, f.incident_id::text AS parent_id, NULL::int AS revision,
            NULL::text AS check_id, NULL::text AS evidence_revision_digest,
            i.reference || ' · ' || f.title AS title, i.title AS detail,
            f.due_on AS due_on, NULL::date AS waiting_since
     FROM incident_follow_ups f
     JOIN incidents i
       ON (i.workspace_id, i.id) = (f.workspace_id, f.incident_id)
     WHERE f.workspace_id = $1
       AND f.owner_member_id = $2
       AND f.status = 'open'"
        .to_owned()
}
