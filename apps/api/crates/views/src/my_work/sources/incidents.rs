use open_compliance_audit::incidents::{
    constants::GDPR_AUTHORITY_DEADLINE_HOURS, reporting::laws::REPORT_DUE_SOON_HOURS,
};

use super::{
    super::{Source, WorkAction, WorkKind},
    current_owner, owned_or_left, program_member,
};
use crate::route_guard::{ANY_INTERNAL_MEMBER, MANAGE_PROGRAM};

/// Real personal data breaches (`is_exercise = false`, kind `personal_data_breach` or `both`)
/// owned by the member, or by nobody who may still own one, whose GDPR Art. 33(1) 72-hour supervisory authority notification clock is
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
    everyone_items: Some(everyone_breaches),
    no_owner_items: Some(no_owner_breaches),
};

/// The next unsent report of each law that a person said applies to a real incident, also after the
/// incident closed, because a final report is often due later. One row for each law; `detail`
/// names the law and the report ("NIS2 early warning"), which the page translates.
pub(super) const REPORTS: Source = Source {
    kind: WorkKind::IncidentReport,
    action: WorkAction::OpenIncident,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: reports,
    everyone_items: Some(everyone_reports),
    no_owner_items: Some(no_owner_reports),
};

/// Open incidents, exercises apart, whose owner left or cannot open them: they would reach nobody, so
/// every member who manages the program is asked. One that [`BREACHES`] or
/// [`REPORTS`] lists by its deadline is left to them.
pub(super) const STUCK: Source = Source {
    kind: WorkKind::SecurityIncident,
    action: WorkAction::OpenIncident,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: stuck,
    everyone_items: Some(stuck),
    no_owner_items: Some(no_owner_stuck),
};

/// Open closing follow-up items (`incident_follow_ups.status = 'open'`) assigned to the member.
/// Dated items follow the register's UTC date rule (`due_on < TODAY_UTC` -> overdue) and the
/// queue's due-soon window (`$4`); undated items appear under `no_date`. Carries only the parent
/// incident reference, follow-up title, and parent incident title.
pub(super) const FOLLOW_UPS: Source = Source {
    kind: WorkKind::IncidentFollowUp,
    action: WorkAction::OpenIncidentFollowUp,
    asks: ANY_INTERNAL_MEMBER,
    grouped: false,
    items: follow_ups,
    everyone_items: Some(everyone_follow_ups),
    no_owner_items: Some(no_owner_follow_ups),
};

/// SQL predicate: a law that `duty` says applies still waits for `report`, whose deadline counts.
const REPORT_WAITING: &str = "duty.decision = 'applies'
               AND report.submitted_at IS NULL AND report.due_at IS NOT NULL";

/// SQL predicate: the notification clock of incident `i` with the breach assessment `b` still runs.
const CLOCK_RUNNING: &str = "i.kind IN ('personal_data_breach', 'both')
           AND b.aware_at IS NOT NULL
           AND b.authority_notified_at IS NULL
           AND b.authority_notification_decision <> 'not_required'";

fn breaches_where(extra: &str) -> String {
    let deadline_hours = GDPR_AUTHORITY_DEADLINE_HOURS;
    let max_due_soon_hours = deadline_hours - 1;
    let active = current_owner("i.owner_member_id");
    format!(
        "SELECT i.id::text AS id, NULL::text AS parent_id, NULL::int AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                i.reference || ' · ' || i.title AS title, NULL::text AS detail,
                ((b.aware_at + interval '{deadline_hours} hours') AT TIME ZONE 'UTC')::date AS due_on,
                NULL::timestamptz AS waiting_since,
                i.owner_member_id AS owner_member_id,
                ({active}) AS owner_active,
                FALSE AS can_move_due_date,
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
           AND NOT i.is_exercise{extra}
           AND {CLOCK_RUNNING}"
    )
}

fn breaches() -> String {
    breaches_where(&format!(
        "\n           AND (i.owner_member_id = $2 OR NOT ({}))",
        program_member("i.owner_member_id")
    ))
}

fn everyone_breaches() -> String {
    breaches_where("")
}

fn no_owner_breaches() -> String {
    breaches_where(&format!(
        "\n           AND NOT ({})",
        current_owner("i.owner_member_id")
    ))
}

fn reports_where(extra: &str) -> String {
    let active = current_owner("i.owner_member_id");
    format!(
        "SELECT i.id::text || ':' || r.law::text AS id, i.id::text AS parent_id,
                NULL::int AS revision, NULL::text AS check_id,
                NULL::text AS evidence_revision_digest,
                i.reference || ' · ' || i.title AS title,
                upper(r.law::text) || ' ' || replace(r.report::text, '_', ' ') AS detail,
                (r.due_at AT TIME ZONE 'UTC')::date AS due_on,
                NULL::timestamptz AS waiting_since,
                i.owner_member_id AS owner_member_id,
                ({active}) AS owner_active,
                FALSE AS can_move_due_date,
                CASE
                    WHEN statement_timestamp() > r.due_at THEN 'overdue'
                    WHEN statement_timestamp()
                         >= r.due_at - interval '{REPORT_DUE_SOON_HOURS} hours' THEN 'due_soon'
                    ELSE 'upcoming'
                END AS state_override
         FROM (
             SELECT DISTINCT ON (report.incident_id, report.law) report.*
             FROM incident_authority_reports report
             JOIN incident_reporting_duties duty
               ON (duty.workspace_id, duty.incident_id, duty.law)
                = (report.workspace_id, report.incident_id, report.law)
             WHERE report.workspace_id = $1
               AND {REPORT_WAITING}
             ORDER BY report.incident_id, report.law, report.due_at, report.report
         ) r
         JOIN incidents i ON (i.workspace_id, i.id) = (r.workspace_id, r.incident_id)
         WHERE NOT i.is_exercise{extra}"
    )
}

fn reports() -> String {
    reports_where(&format!(
        "\n           AND (i.owner_member_id = $2 OR NOT ({}))",
        program_member("i.owner_member_id")
    ))
}

fn everyone_reports() -> String {
    reports_where("")
}

fn no_owner_reports() -> String {
    reports_where(&format!(
        "\n           AND NOT ({})",
        current_owner("i.owner_member_id")
    ))
}

fn stuck_where(owner_may_act: &str) -> String {
    let active = current_owner("i.owner_member_id");
    format!(
        "SELECT i.id::text AS id, NULL::text AS parent_id, NULL::int AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                i.reference || ' · ' || i.title AS title, NULL::text AS detail,
                NULL::date AS due_on, i.reported_at AS waiting_since,
                i.owner_member_id AS owner_member_id,
                ({active}) AS owner_active,
                FALSE AS can_move_due_date, NULL::text AS state_override
         FROM incidents i
         WHERE i.workspace_id = $1
           AND NOT i.is_exercise
           AND i.state <> 'closed'
           AND NOT ({owner_may_act})
           AND NOT EXISTS (
               SELECT 1 FROM incident_breach_assessments b
               WHERE (b.workspace_id, b.incident_id) = (i.workspace_id, i.id) AND {CLOCK_RUNNING})
           AND NOT EXISTS (
               SELECT 1 FROM incident_authority_reports report
               JOIN incident_reporting_duties duty
                 ON (duty.workspace_id, duty.incident_id, duty.law)
                  = (report.workspace_id, report.incident_id, report.law)
               WHERE (report.workspace_id, report.incident_id) = (i.workspace_id, i.id)
                 AND {REPORT_WAITING})"
    )
}

fn stuck() -> String {
    stuck_where(&program_member("i.owner_member_id"))
}

fn no_owner_stuck() -> String {
    stuck_where(&current_owner("i.owner_member_id"))
}

fn follow_ups_where(extra: &str) -> String {
    let active = current_owner("f.owner_member_id");
    format!(
        "SELECT f.id::text AS id, f.incident_id::text AS parent_id, NULL::int AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                i.reference || ' · ' || f.title AS title, i.title AS detail,
                f.due_on AS due_on, NULL::timestamptz AS waiting_since,
                f.owner_member_id AS owner_member_id,
                ({active}) AS owner_active,
                FALSE AS can_move_due_date
         FROM incident_follow_ups f
         JOIN incidents i
           ON (i.workspace_id, i.id) = (f.workspace_id, f.incident_id)
         WHERE f.workspace_id = $1{extra}
           AND f.status = 'open'"
    )
}

fn follow_ups() -> String {
    follow_ups_where(&format!(
        "\n           AND {}",
        owned_or_left("f.owner_member_id")
    ))
}

fn everyone_follow_ups() -> String {
    follow_ups_where("")
}

fn no_owner_follow_ups() -> String {
    follow_ups_where(&format!(
        "\n           AND NOT ({})",
        current_owner("f.owner_member_id")
    ))
}
