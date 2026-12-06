use super::super::{Source, WorkAction, WorkKind};
use crate::route_guard::MANAGE_PROGRAM;

/// Draft management reviews (by their scheduled review date), and the workspace's management
/// review cadence due date when no draft review is open. Every member who manages the program is
/// asked, so overdue reviews appear in Overview and My work.
pub(super) const MANAGEMENT_REVIEWS: Source = Source {
    kind: WorkKind::ManagementReview,
    action: WorkAction::OpenManagementReview,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: management_reviews,
};

/// Planned or in-progress internal audits (by their planned date), and the workspace's internal
/// audit programme cadence due date when no open audit exists.
pub(super) const INTERNAL_AUDITS: Source = Source {
    kind: WorkKind::InternalAudit,
    action: WorkAction::OpenInternalAudit,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: internal_audits,
};

/// Open nonconformities and corrective actions workspace-wide (status `open` or
/// `action_completed`), governed by their due date. Shown to every member who manages the program
/// so overdue corrective actions appear in Overview and My work regardless of assignee.
pub(super) const CORRECTIVE_ACTIONS: Source = Source {
    kind: WorkKind::CorrectiveAction,
    action: WorkAction::OpenCorrectiveAction,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: corrective_actions,
};

fn management_reviews() -> String {
    "SELECT review.id::text AS id, NULL::text AS parent_id, latest.revision AS revision,
            NULL::text AS check_id, NULL::text AS evidence_revision_digest,
            latest.title AS title, NULL::text AS detail,
            latest.review_date AS due_on, NULL::date AS waiting_since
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
            cadence.management_review_next_due_on AS due_on, NULL::date AS waiting_since
     FROM program_governance_cadences cadence
     WHERE cadence.workspace_id = $1
       AND cadence.management_review_next_due_on IS NOT NULL
       AND NOT EXISTS (
           SELECT 1 FROM management_reviews review
           JOIN LATERAL (
               SELECT status FROM management_review_revisions rev
               WHERE (rev.workspace_id, rev.review_id) = (review.workspace_id, review.id)
               ORDER BY rev.revision DESC LIMIT 1
           ) latest ON TRUE
           WHERE review.workspace_id = $1 AND latest.status = 'draft'
       )"
    .to_owned()
}

fn internal_audits() -> String {
    "SELECT audit.id::text AS id, NULL::text AS parent_id, latest.revision AS revision,
            NULL::text AS check_id, NULL::text AS evidence_revision_digest,
            latest.title AS title, NULL::text AS detail,
            latest.planned_date AS due_on, NULL::date AS waiting_since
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
            cadence.internal_audit_next_due_on AS due_on, NULL::date AS waiting_since
     FROM program_governance_cadences cadence
     WHERE cadence.workspace_id = $1
       AND cadence.internal_audit_next_due_on IS NOT NULL
       AND NOT EXISTS (
           SELECT 1 FROM internal_audits audit
           JOIN LATERAL (
               SELECT status FROM internal_audit_revisions rev
               WHERE (rev.workspace_id, rev.audit_id) = (audit.workspace_id, audit.id)
               ORDER BY rev.revision DESC LIMIT 1
           ) latest ON TRUE
           WHERE audit.workspace_id = $1 AND latest.status IN ('planned', 'in_progress')
       )"
    .to_owned()
}

fn corrective_actions() -> String {
    "SELECT nc.id::text AS id, NULL::text AS parent_id, latest.revision AS revision,
            NULL::text AS check_id, NULL::text AS evidence_revision_digest,
            latest.title AS title, NULL::text AS detail,
            latest.due_on AS due_on, NULL::date AS waiting_since
     FROM nonconformities nc
     JOIN LATERAL (
         SELECT revision, title, due_on, status
         FROM nonconformity_revisions rev
         WHERE (rev.workspace_id, rev.nonconformity_id) = (nc.workspace_id, nc.id)
         ORDER BY rev.revision DESC LIMIT 1
     ) latest ON TRUE
     WHERE nc.workspace_id = $1 AND latest.status <> 'closed'"
        .to_owned()
}
