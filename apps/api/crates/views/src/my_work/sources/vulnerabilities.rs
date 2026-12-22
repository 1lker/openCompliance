use open_compliance_controls::vulnerabilities::store::EFFECTIVE_STATUS_SQL;

use super::super::{Source, WorkAction, WorkKind};
use crate::route_guard::{APPROVE, MANAGE_PROGRAM};

/// Open and in-progress vulnerabilities owned by the member, governed by their immutable
/// policy-computed fix-by date (`due_date`). Uses `vulnerabilities::store::EFFECTIVE_STATUS_SQL`,
/// so expired acceptances (`accepted_expires_on < today UTC`) automatically return to `open` while
/// fixed, false-positive, and actively accepted findings are excluded.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::Vulnerability,
    action: WorkAction::OpenVulnerability,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: Some(no_owner),
};

const ACTIVE_OWNER: &str = "EXISTS (SELECT 1 FROM workspace_members owner
    WHERE owner.workspace_id = $1
      AND owner.member_id = v.owner_member_id
      AND owner.role = 'operator')";

fn query(extra: &str) -> String {
    format!(
        "SELECT v.id::text AS id, NULL::text AS parent_id, NULL::int AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                v.title AS title, NULLIF(btrim(v.external_key), '') AS detail,
                v.due_date AS due_on, NULL::date AS waiting_since,
                v.owner_member_id AS owner_member_id,
                ({ACTIVE_OWNER}) AS owner_active,
                FALSE AS can_move_due_date
         FROM vulnerabilities v
         WHERE v.workspace_id = $1{extra}
           AND v.status IN ('open', 'in_progress', 'accepted')
           AND ({EFFECTIVE_STATUS_SQL}) IN ('open', 'in_progress')"
    )
}

fn items() -> String {
    query("\n           AND v.owner_member_id = $2")
}

fn everyone() -> String {
    query("")
}

fn no_owner() -> String {
    query(&format!("\n           AND NOT ({ACTIVE_OWNER})"))
}

/// Proposals to accept a vulnerability's risk that an approver other than the proposer decides. One
/// whose own end date passed can no longer be decided.
pub(super) const ACCEPTANCE_DECISIONS: Source = Source {
    kind: WorkKind::VulnerabilityDecision,
    action: WorkAction::DecideVulnerabilityAcceptance,
    asks: APPROVE,
    grouped: false,
    items: acceptances,
    everyone_items: Some(everyone_acceptances),
    no_owner_items: None,
};

/// Proposals to mark a vulnerability as a false positive that a second person confirms.
pub(super) const FALSE_POSITIVE_DECISIONS: Source = Source {
    kind: WorkKind::VulnerabilityDecision,
    action: WorkAction::ConfirmFalsePositive,
    asks: MANAGE_PROGRAM,
    grouped: false,
    items: false_positives,
    everyone_items: Some(everyone_false_positives),
    no_owner_items: None,
};

/// The undecided rows of `table`. A vulnerability can wait for both decisions, so `prefix` tells their
/// IDs apart; the vulnerability is the parent.
fn undecided(table: &str, prefix: &str, detail: &str, filter: &str) -> String {
    format!(
        "SELECT '{prefix}:' || proposal.id AS id, v.id::text AS parent_id, NULL::int AS revision,
                NULL::text AS check_id, NULL::text AS evidence_revision_digest,
                v.title AS title, '{detail}' AS detail, NULL::date AS due_on,
                (proposal.proposed_at AT TIME ZONE 'UTC')::date AS waiting_since,
                NULL::text AS owner_member_id, NULL::boolean AS owner_active,
                FALSE AS can_move_due_date
         FROM {table} proposal
         JOIN vulnerabilities v
           ON (v.workspace_id, v.id) = (proposal.workspace_id, proposal.vulnerability_id)
         WHERE proposal.workspace_id = $1 AND proposal.decision IS NULL
           AND ({EFFECTIVE_STATUS_SQL}) IN ('open', 'in_progress') AND {filter}"
    )
}

const NOT_PROPOSER: &str = "proposal.proposed_by_member_id <> $2";

fn acceptances_where(filter: &str) -> String {
    undecided(
        "vulnerability_acceptances",
        "acceptance",
        "Risk acceptance",
        &format!(
            "proposal.expires_on >= (statement_timestamp() AT TIME ZONE 'UTC')::date AND {filter}"
        ),
    )
}

fn acceptances() -> String {
    acceptances_where(NOT_PROPOSER)
}

fn everyone_acceptances() -> String {
    acceptances_where("TRUE")
}

fn false_positives_where(filter: &str) -> String {
    undecided(
        "vulnerability_false_positive_proposals",
        "false-positive",
        "False positive",
        filter,
    )
}

fn false_positives() -> String {
    false_positives_where(NOT_PROPOSER)
}

fn everyone_false_positives() -> String {
    false_positives_where("TRUE")
}
