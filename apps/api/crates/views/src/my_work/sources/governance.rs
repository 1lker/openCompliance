use super::super::{Source, WorkAction, WorkKind};
use crate::{
    remediation_tasks::REMEDIATION_OWNERS,
    route_guard::{ASSIGNED_WORK, MANAGE_PROGRAM},
};

/// Draft management reviews (by their scheduled review date), and the workspace's management
/// review cadence due date when no draft review is open. Every member who manages the program is
/// asked, so overdue reviews appear in Overview and My work.
pub(super) const MANAGEMENT_REVIEWS: Source = Source {
    kind: WorkKind::ManagementReview,
    action: WorkAction::OpenManagementReview,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: management_reviews,
    everyone_items: Some(management_reviews),
    no_owner_items: None,
};

/// Planned or in-progress internal audits (by their planned date), and the workspace's internal
/// audit programme cadence due date when no open audit exists.
pub(super) const INTERNAL_AUDITS: Source = Source {
    kind: WorkKind::InternalAudit,
    action: WorkAction::OpenInternalAudit,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: internal_audits,
    everyone_items: Some(internal_audits),
    no_owner_items: None,
};

/// Open nonconformities and corrective actions (status `open` or `action_completed`), governed by
/// their due date. Every assigned owner sees their own until they report the action completed, because
/// only another member may verify it; members who manage
/// the program also see workspace open corrective actions whose owner is still eligible (strictly
/// disjoint from `missing_owners::CORRECTIVE_ACTIONS`).
pub(super) const CORRECTIVE_ACTIONS: Source = Source {
    kind: WorkKind::CorrectiveAction,
    action: WorkAction::OpenCorrectiveAction,
    asks: ASSIGNED_WORK,
    grouped: false,
    items: corrective_actions,
    everyone_items: Some(everyone_corrective_actions),
    no_owner_items: None,
};

/// SQL expression for the effective management review cadence due date on table alias `cadence`:
/// explicit `management_review_next_due_on`, or `last_completed + interval_months` matching
/// `governance::cadence::read`.
pub(crate) const EFFECTIVE_MANAGEMENT_REVIEW_DUE: &str = "COALESCE(
    cadence.management_review_next_due_on,
    CASE WHEN cadence.management_review_interval_months IS NOT NULL THEN (
        SELECT CASE
            WHEN max(latest.review_date) IS NOT NULL
             AND cadence.management_review_interval_months::bigint
                 <= ((EXTRACT(YEAR FROM program_control_review_last_due_on())
                      - EXTRACT(YEAR FROM max(latest.review_date))) * 12
                     + EXTRACT(MONTH FROM program_control_review_last_due_on())
                     - EXTRACT(MONTH FROM max(latest.review_date)))::bigint
            THEN (max(latest.review_date)
                  + make_interval(months => cadence.management_review_interval_months))::date
        END
        FROM management_reviews m
        JOIN LATERAL (
            SELECT status, review_date FROM management_review_revisions r
            WHERE (r.workspace_id, r.review_id) = (m.workspace_id, m.id)
            ORDER BY r.revision DESC LIMIT 1
        ) latest ON TRUE
        WHERE m.workspace_id = cadence.workspace_id AND latest.status = 'completed'
    ) END
)";

/// SQL expression for the effective internal audit cadence due date on table alias `cadence`:
/// explicit `internal_audit_next_due_on`, or `last_completed + interval_months` matching
/// `governance::cadence::read`.
pub(crate) const EFFECTIVE_INTERNAL_AUDIT_DUE: &str = "COALESCE(
    cadence.internal_audit_next_due_on,
    CASE WHEN cadence.internal_audit_interval_months IS NOT NULL THEN (
        SELECT CASE
            WHEN max(latest.audit_date) IS NOT NULL
             AND cadence.internal_audit_interval_months::bigint
                 <= ((EXTRACT(YEAR FROM program_control_review_last_due_on())
                      - EXTRACT(YEAR FROM max(latest.audit_date))) * 12
                     + EXTRACT(MONTH FROM program_control_review_last_due_on())
                     - EXTRACT(MONTH FROM max(latest.audit_date)))::bigint
            THEN (max(latest.audit_date)
                  + make_interval(months => cadence.internal_audit_interval_months))::date
        END
        FROM internal_audits a
        JOIN LATERAL (
            SELECT status, audit_date FROM internal_audit_revisions r
            WHERE (r.workspace_id, r.audit_id) = (a.workspace_id, a.id)
            ORDER BY r.revision DESC LIMIT 1
        ) latest ON TRUE
        WHERE a.workspace_id = cadence.workspace_id AND latest.status = 'completed'
    ) END
)";

fn management_reviews() -> String {
    format!(
        "SELECT review.id::text AS id, NULL::text AS parent_id, latest.revision AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                latest.title AS title, NULL::text AS detail,
                latest.review_date AS due_on, NULL::timestamptz AS waiting_since,
                NULL::text AS owner_member_id, NULL::boolean AS owner_active,
                FALSE AS can_move_due_date
         FROM management_reviews review
         JOIN LATERAL (
             SELECT revision, title, review_date, status
             FROM management_review_revisions rev
             WHERE (rev.workspace_id, rev.review_id) = (review.workspace_id, review.id)
             ORDER BY rev.revision DESC LIMIT 1
         ) latest ON TRUE
         WHERE review.workspace_id = $1 AND latest.status = 'draft'
         UNION ALL
         SELECT 'cadence'::text AS id, NULL::text AS parent_id, NULL::int AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                'Scheduled management review'::text AS title, NULL::text AS detail,
                effective.due_on AS due_on, NULL::timestamptz AS waiting_since,
                NULL::text AS owner_member_id, NULL::boolean AS owner_active,
                FALSE AS can_move_due_date
         FROM program_governance_cadences cadence
         CROSS JOIN LATERAL (SELECT {EFFECTIVE_MANAGEMENT_REVIEW_DUE} AS due_on) effective
         WHERE cadence.workspace_id = $1
           AND effective.due_on IS NOT NULL
           AND NOT EXISTS (
               SELECT 1 FROM management_reviews review
               JOIN LATERAL (
                   SELECT status FROM management_review_revisions rev
                   WHERE (rev.workspace_id, rev.review_id) = (review.workspace_id, review.id)
                   ORDER BY rev.revision DESC LIMIT 1
               ) latest ON TRUE
               WHERE review.workspace_id = $1 AND latest.status = 'draft'
           )"
    )
}

fn internal_audits() -> String {
    format!(
        "SELECT audit.id::text AS id, NULL::text AS parent_id, latest.revision AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                latest.title AS title, NULL::text AS detail,
                latest.planned_date AS due_on, NULL::timestamptz AS waiting_since,
                NULL::text AS owner_member_id, NULL::boolean AS owner_active,
                FALSE AS can_move_due_date
         FROM internal_audits audit
         JOIN LATERAL (
             SELECT revision, title, planned_date, status
             FROM internal_audit_revisions rev
             WHERE (rev.workspace_id, rev.audit_id) = (audit.workspace_id, audit.id)
             ORDER BY rev.revision DESC LIMIT 1
         ) latest ON TRUE
         WHERE audit.workspace_id = $1 AND latest.status IN ('planned', 'in_progress')
         UNION ALL
         SELECT 'cadence'::text AS id, NULL::text AS parent_id, NULL::int AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                'Scheduled internal audit'::text AS title, NULL::text AS detail,
                effective.due_on AS due_on, NULL::timestamptz AS waiting_since,
                NULL::text AS owner_member_id, NULL::boolean AS owner_active,
                FALSE AS can_move_due_date
         FROM program_governance_cadences cadence
         CROSS JOIN LATERAL (SELECT {EFFECTIVE_INTERNAL_AUDIT_DUE} AS due_on) effective
         WHERE cadence.workspace_id = $1
           AND effective.due_on IS NOT NULL
           AND NOT EXISTS (
               SELECT 1 FROM internal_audits audit
               JOIN LATERAL (
                   SELECT status FROM internal_audit_revisions rev
                   WHERE (rev.workspace_id, rev.audit_id) = (audit.workspace_id, audit.id)
                   ORDER BY rev.revision DESC LIMIT 1
               ) latest ON TRUE
               WHERE audit.workspace_id = $1 AND latest.status IN ('planned', 'in_progress')
           )"
    )
}

fn corrective_actions_where(filter: &str) -> String {
    format!(
        "SELECT nc.id::text AS id, NULL::text AS parent_id, latest.revision AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                latest.title AS title, NULL::text AS detail,
                latest.due_on AS due_on, NULL::timestamptz AS waiting_since,
                latest.owner_member_id AS owner_member_id,
                TRUE AS owner_active, TRUE AS can_move_due_date
         FROM nonconformities nc
         JOIN LATERAL (
             SELECT revision, title, due_on, status, owner_member_id
             FROM nonconformity_revisions rev
             WHERE (rev.workspace_id, rev.nonconformity_id) = (nc.workspace_id, nc.id)
             ORDER BY rev.revision DESC LIMIT 1
         ) latest ON TRUE
         WHERE nc.workspace_id = $1
           AND latest.status <> 'closed'
           AND ({filter})"
    )
}

fn corrective_actions() -> String {
    let viewer_manages_program = MANAGE_PROGRAM.member_sql("viewer");
    let owner_admitted = REMEDIATION_OWNERS.member_sql("owner");
    corrective_actions_where(&format!(
        "NOT (latest.status = 'action_completed' AND latest.owner_member_id = $2)
         AND (latest.owner_member_id = $2
         OR (
             EXISTS (
                 SELECT 1 FROM workspace_members viewer
                 WHERE viewer.workspace_id = $1
                   AND viewer.member_id = $2
                   AND {viewer_manages_program}
             )
             AND EXISTS (
                 SELECT 1 FROM workspace_members owner
                 WHERE owner.workspace_id = $1
                   AND owner.member_id = latest.owner_member_id
                   AND {owner_admitted}
             )
         ))"
    ))
}

fn everyone_corrective_actions() -> String {
    let owner_admitted = REMEDIATION_OWNERS.member_sql("owner");
    corrective_actions_where(&format!(
        "EXISTS (
             SELECT 1 FROM workspace_members owner
             WHERE owner.workspace_id = $1
               AND owner.member_id = latest.owner_member_id
               AND {owner_admitted}
         )"
    ))
}
