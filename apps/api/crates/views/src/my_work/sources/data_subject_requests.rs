use open_compliance_audit::data_subject_requests::store::DSR_OWNERS;

use super::super::{Source, WorkAction, WorkKind};
use crate::{control_register::TODAY_UTC, route_guard::PRIVACY};

/// Open data subject requests owned by the member. One that nobody who may own it still owns goes to
/// the members who can assign it, since the legal deadline runs on without them. Governed by their live statutory GDPR Art. 12(3)
/// deadline (initial or extended due date plus completed and active identity-verification wait
/// pause days, matching `data_subject_requests::store`).
///
/// One row per request for its owner, distinct from per-system remediation tasks in
/// `remediation_tasks`. Never reads `data_subject_request_requesters` or free-text `summary`, so
/// My work, Home, and daily digests carry only the pseudonymous `requester_ref`.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::DataSubjectRequest,
    action: WorkAction::OpenDataSubjectRequest,
    asks: DSR_OWNERS,
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: Some(no_owner),
};

fn active_owner() -> String {
    format!(
        "EXISTS (SELECT 1 FROM workspace_members owner
                 WHERE owner.workspace_id = $1
                   AND owner.member_id = d.owner_member_id
                   AND {})",
        DSR_OWNERS.member_sql("owner"),
    )
}

fn query(extra: &str) -> String {
    let active = active_owner();
    format!(
        "SELECT d.id::text AS id, NULL::text AS parent_id, NULL::int AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                d.requester_ref AS title, NULL::text AS detail,
                (COALESCE(d.extended_due_on, d.initial_due_on)
                 + pause_agg.completed_pause_days::integer
                 + CASE
                     WHEN pause_agg.active_paused_on IS NOT NULL
                      AND {TODAY_UTC} > pause_agg.active_paused_on
                     THEN ({TODAY_UTC} - pause_agg.active_paused_on)
                     ELSE 0
                   END) AS due_on,
                NULL::timestamptz AS waiting_since,
                d.owner_member_id AS owner_member_id,
                ({active}) AS owner_active,
                FALSE AS can_move_due_date
         FROM data_subject_requests d
         LEFT JOIN LATERAL (
             SELECT COALESCE(SUM(p.paused_days), 0)::bigint AS completed_pause_days,
                    MAX(CASE WHEN p.resumed_on IS NULL THEN p.paused_on END) AS active_paused_on
             FROM dsr_clock_pauses p
             WHERE (p.workspace_id, p.dsr_id) = (d.workspace_id, d.id)
         ) pause_agg ON TRUE
         WHERE d.workspace_id = $1
           AND d.closed_at IS NULL{extra}"
    )
}

fn items() -> String {
    query(&format!(
        "\n           AND (d.owner_member_id = $2 OR (NOT ({active}) AND EXISTS (
               SELECT 1 FROM workspace_members reader
               WHERE reader.workspace_id = $1 AND reader.member_id = $2 AND {assigns}
           )))",
        active = active_owner(),
        assigns = PRIVACY.member_sql("reader"),
    ))
}

fn everyone() -> String {
    query("")
}

fn no_owner() -> String {
    query(&format!("\n           AND NOT ({})", active_owner()))
}
