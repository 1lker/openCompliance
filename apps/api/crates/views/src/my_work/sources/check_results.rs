use super::super::{Source, WorkAction, WorkKind};
use crate::{needs_attention::open_remediations, route_guard::MANAGE_PROGRAM};

/// Checks whose latest result failed and that no one is following yet.
pub(super) const FAILED: Source = Source {
    kind: WorkKind::FailedCheck,
    action: WorkAction::OpenCheck,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: failed,
};

/// Checks whose latest result is insufficient evidence and that no one is following yet.
pub(super) const INSUFFICIENT_EVIDENCE: Source = Source {
    kind: WorkKind::InsufficientEvidence,
    action: WorkAction::OpenCheck,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: insufficient_evidence,
};

fn failed() -> String {
    items("failed")
}

fn insufficient_evidence() -> String {
    items("insufficient_evidence")
}

/// Checks of the workspace with the result `status` that are the latest run of their subject (a
/// connector check's provider, rule and target; a check without a connector record stands alone),
/// waiting since the day they were checked. Every member who manages the program is asked. A check an open remediation
/// task follows is the task owner's work, a check with an exception waiting for its decision is the
/// reviewer's, and a check with an approved exception is accepted, or once that exception expires,
/// its owner's work.
fn items(status: &str) -> String {
    format!(
        "SELECT recorded.id AS id,NULL::text AS parent_id,NULL::int AS revision,recorded.id AS check_id,
                NULL::text AS evidence_revision_digest,recorded.title AS title,recorded.repository AS detail,
                NULL::date AS due_on,(recorded.checked_at AT TIME ZONE 'UTC')::date AS waiting_since
         FROM checks recorded
         LEFT JOIN connector_check_records record
           ON (record.workspace_id,record.check_id)=(recorded.workspace_id,recorded.id)
         WHERE recorded.workspace_id=$1 AND recorded.status='{status}'
           AND NOT EXISTS (
               SELECT 1 FROM connector_check_records later_record
               JOIN checks later ON (later.workspace_id,later.id)=(later_record.workspace_id,later_record.check_id)
               WHERE (later_record.workspace_id,later_record.provider,later_record.rule_id,later_record.target_id)
                     =(record.workspace_id,record.provider,record.rule_id,record.target_id)
                 AND (later.checked_at,later.id)>(recorded.checked_at,recorded.id)
           )
           AND NOT EXISTS (
               SELECT 1 FROM ({open_remediations}) task WHERE task.failure_check_id=recorded.id
           )
           AND NOT EXISTS (
               SELECT 1 FROM check_exception_proposals proposal
               LEFT JOIN check_exception_decisions decision
                 ON (decision.workspace_id,decision.check_id,decision.exception_id)
                    =(proposal.workspace_id,proposal.check_id,proposal.id)
               WHERE (proposal.workspace_id,proposal.check_id)=(recorded.workspace_id,recorded.id)
                 AND (decision.decision='approved'
                      OR (decision.decision IS NULL AND proposal.expires_at > statement_timestamp()))
           )",
        open_remediations = open_remediations(),
    )
}
