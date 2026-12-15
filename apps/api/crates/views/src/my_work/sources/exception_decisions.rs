use std::num::NonZeroU64;

use sqlx::PgConnection;

use super::super::{Source, WorkAction, WorkKind};
use crate::{
    access::Member,
    check_review::exceptions::{EXCEPTION_STATE, owns_control},
    github_inventory,
    route_guard::APPROVE,
};

/// Exception proposals waiting for an independent decision from an internal member whose presets
/// grant approval and who is neither the proposer nor the owner, nor owns a control the check is
/// evidence for or the compensating control it relies on. A proposal that can no longer be
/// decided is not work (`$9`). The work has no deadline: it is dated by the day the proposal was
/// made, and the approver sees how long it has waited.
pub(super) const SOURCE: Source = Source {
    kind: WorkKind::ExceptionDecision,
    action: WorkAction::DecideException,
    asks: APPROVE,
    grouped: false,
    items,
    everyone_items: Some(everyone),
    no_owner_items: None,
};

fn select(from_where: &str) -> String {
    format!(
        "SELECT p.id::text AS id,NULL::text AS parent_id,NULL::int AS revision,
                p.check_id AS check_id,p.evidence_revision_digest AS evidence_revision_digest,
                COALESCE(receipt.evidence->>'title',p.check_id) AS title,
                p.reason AS detail,NULL::date AS due_on,(p.proposed_at AT TIME ZONE 'UTC')::date AS waiting_since,
                NULL::text AS owner_member_id,NULL::boolean AS owner_active,
                FALSE AS can_move_due_date
         {from_where} AND p.id <> ALL($9::bigint[])"
    )
}

fn items() -> String {
    select(&candidates("$10", "$11"))
}

fn everyone() -> String {
    select(&all_pending("$10", "$11"))
}

/// Every pending proposal in `$1` whose receipt is live and belongs to the current GitHub
/// installation.
fn all_pending(org_rules_param: &str, installation_param: &str) -> String {
    format!(
        "FROM check_exception_proposals p
         LEFT JOIN check_exception_decisions d
           ON (d.workspace_id,d.check_id,d.exception_id)=(p.workspace_id,p.check_id,p.id)
         JOIN review_evidence_receipts receipt
           ON (receipt.workspace_id,receipt.check_id,receipt.evidence_revision_digest)=
              (p.workspace_id,p.check_id,p.evidence_revision_digest)
          AND receipt.tombstoned_at IS NULL
         WHERE p.workspace_id=$1 AND ({EXCEPTION_STATE})='pending'
           AND {current_org}",
        current_org = github_inventory::current_organization_check(
            "p.workspace_id",
            "p.check_id",
            org_rules_param,
            installation_param,
        ),
    )
}

/// The pending proposals the member would be asked to decide, before those that can no longer be
/// decided are left out. `$1` is the workspace ID and `$2` the member ID; `org_rules_param` and
/// `installation_param` scope GitHub organization checks to the current installation.
fn candidates(org_rules_param: &str, installation_param: &str) -> String {
    format!(
        "{pending}
           AND p.owner_member_id<>$2 AND p.proposed_by_member_id<>$2
           AND NOT {owns}",
        pending = all_pending(org_rules_param, installation_param),
        owns = owns_control("$2", "p.check_id", "p.compensating_control_id"),
    )
}

/// The IDs of the pending proposals the member would be asked to decide: the only ones whose
/// evidence My work reads to leave out those that can no longer be decided.
pub(in crate::my_work) async fn candidate_ids(
    connection: &mut PgConnection,
    member: &Member,
    github_installation: Option<NonZeroU64>,
) -> Result<Vec<i64>, sqlx::Error> {
    let organization_rules = github_inventory::organization_rule_ids();
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT p.id {}",
        candidates("$3", "$4")
    )))
    .bind(&member.workspace_id)
    .bind(&member.member_id)
    .bind(&organization_rules)
    .bind(github_installation.map(|installation| installation.to_string()))
    .fetch_all(connection)
    .await
}
